// Each Pi Roam facet bundles its imports; it cannot read a sibling plugin’s files.
export const source = String.raw`
// A user-level watchdog, not a sandbox. The only roots are local tool shells
// that register themselves before running a command. An inherited fd is never enough.
#define __STDC_WANT_LIB_EXT1__ 1
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

// XNU sys/proc_info_private.h. A pid alone could signal an unrelated program
// after reuse. No fallback to kill(pid, ...) on an unknown layout.
#define PROC_PIDUNIQIDENTIFIERINFO 17
struct identity {
    uint8_t uuid[16];
    uint64_t unique, parent;
    int32_t version, parent_version;
    uint64_t reserved[2];
};
struct key { uint64_t unique; int32_t version; pid_t pid, session; int root; };
struct process { struct identity id; pid_t pid; bool ours; };
static int file, queue = -1;
static const char *closing;
static char boot[37];
static struct stat ledger, marker;

static void fail(const char *what) {
    perror(what);
    exit(1);
}

static bool identify(pid_t pid, struct identity *id) {
    return pid > 1 && proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, id, sizeof(*id)) == sizeof(*id)
        && id->unique && id->version;
}

// The worker can go away before branch cleanup. Share the last known kernel
// identities with its successor and the cleaner, never carrying them across boots.
static size_t lock(void) {
    struct stat s;
    if (flock(file, LOCK_EX) || fstat(file, &s)) fail("lock job file");
    if (!S_ISREG(s.st_mode) || s.st_uid != getuid() || (s.st_mode & 0777) != 0600 || s.st_nlink > 1) exit(2);
    ledger = s;
    if (!s.st_nlink) return 0;
    char previous[sizeof(boot)];
    if (s.st_size) {
        if (pread(file, previous, sizeof(previous), 0) != sizeof(previous)) fail("read job boot");
        if (!memcmp(boot, previous, sizeof(boot))) {
            size_t bytes = s.st_size - sizeof(boot);
            if (bytes % sizeof(struct key)) exit(2);
            return bytes / sizeof(struct key);
        }
    }
    if (ftruncate(file, 0) || pwrite(file, boot, sizeof(boot), 0) != sizeof(boot)) fail("record job boot");
    return 0;
}

static void unlock(void) {
    if (flock(file, LOCK_UN)) fail("unlock job file");
}

// Killing a PTY master also hangs up the terminal it serves. Neither end is ours.
static bool protected_fds(pid_t pid) {
    static struct proc_fdinfo *fds;
    static int bytes;
    int used;
    for (;;) {
        errno = 0;
        used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
        if (used <= 0) return errno != 0;
        if (used < bytes) break;
        bytes = used + 1024;
        fds = realloc(fds, bytes);
        if (!fds) fail("size descriptor list");
    }
    for (size_t i = 0; i < used / sizeof(*fds); i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfowithpath fd;
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEPATHINFO, &fd, sizeof(fd)) != sizeof(fd)) {
            if (errno == EBADF || errno == ENOENT) continue; // closed since the list
            return true;
        }
        const char *path = fd.pvip.vip_path;
        if (!strcmp(path, "/dev/ptmx") || !strncmp(path, "/dev/tty", 8)) return true;
        // Pi hosts hold the private build directory itself, across updates.
        if (fd.pvip.vip_vi.vi_stat.vst_ino == marker.st_ino && fd.pvip.vip_vi.vi_stat.vst_dev == (uint32_t)marker.st_dev) return true;
        if (fds[i].proc_fd == 19 && strstr(path, "/ultimate-roam/jobs-v2/") &&
            (fd.pvip.vip_vi.vi_stat.vst_ino != ledger.st_ino || fd.pvip.vip_vi.vi_stat.vst_dev != (uint32_t)ledger.st_dev)) return true;
    }
    return false;
}

static bool allowed(pid_t pid) {
    struct proc_bsdinfo info;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) ||
        info.pbi_uid != getuid() || info.pbi_ruid != getuid() || info.pbi_status == SZOMB ||
        (info.pbi_flags & (PROC_FLAG_CONTROLT | PROC_FLAG_CTTY))) return false;
    // Do not follow a nested Pi into its other workers. Read argv only of a
    // candidate Node process, never search shell command text or environment.
    if (protected_fds(pid) || !strcmp(info.pbi_comm, "pi-roam") || !strcmp(info.pbi_comm, "pi-env")) return false;
    if (strcmp(info.pbi_comm, "node")) return true;
    static char *args;
    static int capacity;
    if (!args) {
        size_t size = sizeof(capacity);
        if (sysctlbyname("kern.argmax", &capacity, &size, NULL, 0)) fail("kern.argmax");
        args = malloc(capacity);
        if (!args) fail("allocate arguments");
    }
    int mib[] = { CTL_KERN, KERN_PROCARGS2, pid }, argc;
    size_t size = capacity;
    if (sysctl(mib, 3, args, &size, NULL, 0) || size <= sizeof(argc)) return false;
    memcpy(&argc, args, sizeof(argc));
    char *end = args + size, *p = memchr(args + sizeof(argc), 0, size - sizeof(argc));
    bool ok = false;
    if (p) {
        while (p < end && !*p) p++;
        for (int i = 0; i < argc && p < end; i++) {
            char *next = memchr(p, 0, end - p);
            if (!next) break;
            if (i && (!strcmp(p, "-e") || !strcmp(p, "--eval"))) { ok = true; break; }
            const char *base = strrchr(p, '/');
            if (!strcmp(base ? base + 1 : p, "pi-roam") || strstr(p, "/pi-roam/") ||
                strstr(p, "pi-roam.js") || strstr(p, "roam/src/bin.ts")) break;
            p = next + 1;
            ok = i == argc - 1;
        }
    }
    memset_s(args, capacity, 0, size);
    return ok;
}

static void register_shell(void) {
    size_t n = lock();
    struct identity id, self;
    pid_t pid = getppid();
    struct proc_bsdinfo info;
    if (!ledger.st_nlink || !identify(getpid(), &self) || !identify(pid, &id) ||
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) ||
        (strcmp(info.pbi_comm, "bash") && strcmp(info.pbi_comm, "sh") && strcmp(info.pbi_comm, "zsh")) ||
        self.parent != id.unique || !allowed(pid)) {
        fprintf(stderr, "Cannot register a local, non-terminal shell; restart the Pi.\n");
        exit(1);
    }
    struct key key = {id.unique, id.version, pid, getsid(pid) == pid ? pid : 0, 1};
    if (pwrite(file, &key, sizeof(key), sizeof(boot) + n * sizeof(key)) != sizeof(key)) fail("register shell");
    unlock();
}

static void send_signal(struct process *p, int sig) {
    struct identity now;
    if (!allowed(p->pid) || !identify(p->pid, &now) || now.unique != p->id.unique || now.version != p->id.version) return;
    audit_token_t token = {0};
    token.val[5] = p->pid;
    token.val[7] = now.version;
    if (proc_signal_with_audittoken(&token, sig) && errno != ESRCH) fail("signal job");
}

// Unique IDs survive exec. The original parent's unique ID and exec version
// survive setsid, nohup and even reparenting to launchd. Don't guess a missing
// link from a PID, process group, folder, executable name or inherited mark.
static int order(const void *a, const void *b) {
    uint64_t x = ((const struct process *)a)->id.unique, y = ((const struct process *)b)->id.unique;
    return (x > y) - (x < y);
}

// A live terminal or nested Pi cuts off its entire subtree, even if a process
// was first observed before it opened a PTY. Never infer a new detached child
// from a dead parent: it could have acquired a terminal between observations.
static bool belongs(struct process *p, struct process *all, size_t count, struct key *known, size_t n, int *root) {
    struct process parent = { .id.unique = p->id.parent };
    struct process *live = bsearch(&parent, all, count, sizeof(*all), order);
    if (live && live->ours && live->id.version == p->id.parent_version) return true;
    for (size_t i = 0; i < n; i++) {
        if (known[i].unique == p->id.unique && known[i].pid == p->pid) {
            *root = known[i].root;
            return *root || !live || live->ours;
        }
    }
    // A shell subshell can fork and exit between samples. Require BOTH its
    // original non-terminal POSIX session and our exact open descriptor. A
    // terminal must start another session, and a nested Pi closes extra fds.
    if (live || p->id.unique <= known[0].unique) return false;
    struct vnode_fdinfo fd;
    if (proc_pidfdinfo(p->pid, 19, PROC_PIDFDVNODEINFO, &fd, sizeof(fd)) != sizeof(fd) ||
        fd.pvi.vi_stat.vst_ino != ledger.st_ino || fd.pvi.vi_stat.vst_dev != (uint32_t)ledger.st_dev) return false;
    pid_t session = getsid(p->pid);
    for (size_t i = 0; i < n; i++) if (session > 1 && session == known[i].session) return true;
    return false;
}

// Retire the file under the same lock as registration. A late shell gets
// either ENOENT on open or a zero link count, never an unguarded start.
static void retire(void) {
    if (!closing || !ledger.st_nlink) return;
    struct stat s;
    if (lstat(closing, &s) || s.st_dev != ledger.st_dev || s.st_ino != ledger.st_ino || unlink(closing)) fail("remove job file");
}

static unsigned snapshot(int sig, uint64_t limit, bool report, bool confirm) {
    size_t n = lock();
    if (!n) { retire(); unlock(); return 0; }
    struct key *known = calloc(n, sizeof(*known));
    if (!known || pread(file, known, n * sizeof(*known), sizeof(boot)) != (ssize_t)(n * sizeof(*known))) fail("read jobs");
    static pid_t *pids;
    static int bytes;
    int used;
    for (;;) {
        used = proc_listpids(PROC_UID_ONLY, getuid(), pids, bytes);
        if (used <= 0) fail("list processes");
        if (used < bytes) break;
        bytes = used + 1024;
        pids = realloc(pids, bytes);
        if (!pids) fail("size process list");
    }
    size_t count = 0, max = used / sizeof(pid_t);
    struct process *all = calloc(max, sizeof(*all));
    struct key *next = calloc(max, sizeof(*next));
    if (!all || !next) fail("allocate process list");
    for (size_t i = 0; i < max; i++) {
        if (pids[i] == getpid() || pids[i] == getppid()) continue;
        if (identify(pids[i], &all[count].id)) all[count++].pid = pids[i];
    }
    // XNU allocates unique IDs in birth order. Decide on all children before
    // signalling any parent. Keep their identities through TERM and escalation.
    qsort(all, count, sizeof(*all), order);
    unsigned found = 0;
    uint64_t total = 0;
    for (size_t i = 0; i < count; i++) {
        struct process *p = &all[i];
        int root = 0;
        if (!belongs(p, all, count, known, n, &root) || !allowed(p->pid)) continue;
        p->ours = true;
        pid_t session = getsid(p->pid);
        if (!root) {
            size_t j = 0;
            while (j < n && known[j].session != session) j++;
            if (j == n) session = 0;
        }
        next[found++] = (struct key){p->id.unique, p->id.version, p->pid, session, root};
        if (queue >= 0) {
            // Wake on fork while short-lived launchers still exist. Darwin has
            // no NOTE_TRACK: the next snapshot must prove each parent link.
            struct kevent event;
            EV_SET(&event, p->pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_FORK | NOTE_EXEC, 0, NULL);
            if (kevent(queue, &event, 1, NULL, 0, NULL) < 0 && errno != ESRCH && errno != EPERM) fail("watch job");
        }
        struct rusage_info_v0 usage;
        if (limit && !proc_pid_rusage(p->pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage)) total += usage.ri_phys_footprint;
    }
    // A shell may fork after proc_listpids and exit before identify. Do not
    // erase its registration on an incomplete snapshot. Re-read under lock
    // after giving the kernel time to publish the child and finish its exec.
    if (found < n && !confirm) {
        free(next);
        free(all);
        free(known);
        unlock();
        usleep(10000);
        return snapshot(sig, limit, report, true);
    }
    size_t size = found * sizeof(*next);
    if (found != n || memcmp(next, known, size)) {
        if (pwrite(file, next, size, sizeof(boot)) != (ssize_t)size || ftruncate(file, sizeof(boot) + size)) fail("save jobs");
    }
    if (limit && total > limit) {
        if (report) { puts("limit"); fflush(stdout); }
        sig = SIGKILL;
    }
    if (sig) for (size_t i = count; i; i--) if (all[i-1].ours) send_signal(&all[i-1], sig);
    if (!found) retire();
    unlock();
    free(next);
    free(all);
    free(known);
    return found;
}

static unsigned scan(int sig, uint64_t limit, bool report) {
    return snapshot(sig, limit, report, false);
}

static unsigned cleanup(void) {
    unsigned n = scan(SIGTERM, 0, false);
    for (int i = 0; n && i < 70; i++) {
        usleep(100000);
        if (!scan(i < 49 ? 0 : SIGKILL, 0, false)) return n;
    }
    if (n) {
        fprintf(stderr, "Job still running; stop the job and retry cleanup.\n");
        exit(1);
    }
    return 0;
}

int main(int argc, char **argv) {
    struct identity self;
    if (!identify(getpid(), &self)) fail("unsupported macOS process identity");
    if (argc == 2 && !strcmp(argv[1], "probe")) { puts("ready"); return 0; }
    if (argc < 3) return 2;
    char *slash = strrchr(argv[0], '/');
    if (!slash) return 2;
    *slash = 0;
    if (stat(argv[0], &marker) || !S_ISDIR(marker.st_mode)) fail("check Pi host marker");
    *slash = '/';
    signal(SIGPIPE, SIG_IGN);
    const char *name = strrchr(argv[2], '/');
    if (!name || strlen(name + 1) != 64 || strspn(name + 1, "0123456789abcdef") != 64) return 2;
    file = open(argv[2], O_RDWR | O_NOFOLLOW | O_NONBLOCK);
    if (file < 0) fail("open job file");
    size_t size = sizeof(boot);
    if (sysctlbyname("kern.bootsessionuuid", boot, &size, NULL, 0) || size != sizeof(boot)) fail("read boot id");
    if (!strcmp(argv[1], "root")) { register_shell(); return 0; }
    if (!strcmp(argv[1], "clean")) { closing = argv[2]; printf("%u\n", cleanup()); return 0; }
    bool command = !strcmp(argv[1], "command");
    if (argc != 4 || (!command && strcmp(argv[1], "session"))) return 2;
    uint64_t limit = strtoull(argv[3], NULL, 10);
    if (!limit) return 2;
    lock();
    unlock();
    queue = kqueue();
    struct kevent watches[2];
    EV_SET(&watches[0], STDIN_FILENO, EVFILT_READ, EV_ADD, 0, 0, NULL);
    EV_SET(&watches[1], file, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_EXTEND, 0, NULL);
    if (kevent(queue, watches, 2, NULL, 0, NULL) < 0) fail("watch registrations");
    puts("ready");
    fflush(stdout);
    const struct timespec sample = {0, 150000000};
    bool active = scan(0, limit, true);
    for (;;) {
        struct kevent events[64];
        int ready = kevent(queue, NULL, 0, events, 64, active ? &sample : NULL);
        if (ready < 0) {
            if (errno == EINTR) continue;
            fail("watch jobs");
        }
        bool done = false;
        for (int i = 0; i < ready; i++) if (events[i].filter == EVFILT_READ) done = true;
        if (done) break;
        active = scan(0, limit, true);
    }
    close(queue);
    queue = -1;
    if (command) { closing = argv[2]; cleanup(); }
    else while (scan(0, limit, false)) usleep(150000);
    return 0;
}
`;
