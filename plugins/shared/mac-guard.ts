// scripts/mac-guard builds the opt-in Darwin watchdog. Only a local tool shell
// registers. Nothing goes into the worker's environment.
import { execFile, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { closeSync, constants, existsSync, mkdirSync, openSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import { LIMIT } from "./memory-group.ts";

const helper = join(homedir(), ".local/lib/ultimate-roam/mac-guard-v2");
const enabled = process.platform === "darwin" && existsSync(helper);
// A nested Pi loading these plugins is a boundary even under a custom Node
// launcher. Hold one non-inheritable descriptor per host across plugin reloads.
const protectedHost = Symbol.for("ultimate.mac.protected-host");
const host = globalThis as { [protectedHost]?: number };
if (enabled) host[protectedHost] ??= openSync(helper, constants.O_RDONLY | constants.O_NOFOLLOW);
const folder = join(homedir(), ".cache/ultimate-roam/jobs-v2");
const tagOf = (session: string) => createHash("sha256").update(session).digest("hex");
const failure = "Mac resource guard stopped. Rebuild with scripts/mac-guard and restart the Pi.";

const quote = (word: string) => `'${word.replaceAll("'", "'\\''")}'`;

async function clean(file: string) {
	if (!existsSync(file)) return 0;
	const { stdout } = await promisify(execFile)(helper, ["clean", file], { timeout: 12_000 });
	return Number(stdout.trim());
}

function monitor(mode: "session" | "command", tag: string, limit: number) {
	mkdirSync(folder, { recursive: true, mode: 0o700 });
	const file = join(folder, tag);
	closeSync(
		openSync(file, constants.O_CREAT | constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600),
	);
	const child = spawn(helper, [mode, file, String(limit)], {
		stdio: ["pipe", "pipe", "inherit"],
		detached: true,
	});
	const lost = new AbortController();
	let hits = 0;
	let stopping = false;
	const failed = lost.signal;
	const ready = Promise.withResolvers<void>();
	const closed = Promise.withResolvers<void>();
	const fail = (error: Error) => {
		if (failed.aborted) return;
		lost.abort();
		ready.resolve(); // enter refuses to start the command when failed.
		console.error(failure, error);
		// Pi Roam cancels local bash with a group kill. On monitor loss, use
		// only the native cleaner and its identity checks, not that cancellation.
		if (mode === "session") void clean(file).catch((why) => console.error(failure, why));
	};
	child.once("error", fail);
	child.stdin.on("error", fail);
	child.once("close", (status) => {
		if (!stopping || status !== 0) fail(new Error(`${failure} Exit: ${status}`));
		closed.resolve();
	});
	createInterface({ input: child.stdout }).on("line", (line) => {
		if (line === "ready") ready.resolve();
		if (line === "limit") hits++;
	});
	return {
		// One line keeps line numbers the same. The helper registers its own parent.
		prefix: `exec 19<${quote(file)} && ${quote(helper)} root ${quote(file)} || exit 125; `,
		ready: ready.promise,
		failed,
		enter() {
			if (failed.aborted || stopping) throw new Error(failure);
			const before = hits;
			return () => {
				if (failed.aborted) return failure;
				return hits === before
					? ""
					: `Mac resource guard stopped this ${mode}'s jobs: their combined memory exceeded ${Math.round(limit / 2 ** 20)} MiB. Run fewer jobs at once.`;
			};
		},
		async stop() {
			if (!stopping) {
				stopping = true;
				child.stdin.end();
				if (mode === "session") {
					// The monitor stays with any detached jobs past the worker's lifetime.
					child.unref();
					child.stdout.destroy();
				}
			}
			if (mode === "session") return;
			const done = await Promise.race([closed.promise.then(() => true), sleep(12_000, false, { ref: false })]);
			if (!done) {
				child.stdout.destroy();
				child.unref();
				throw new Error(`Mac resource guard didn't finish cleanup. Check jobs in ${file} and restart the Pi.`);
			}
			if (failed.aborted) await clean(file);
		},
	};
}

/** A check, background test or setup command owns its descendants until the command ends. */
export function macCommand(limit = LIMIT) {
	return enabled ? monitor("command", tagOf(randomUUID()), limit) : undefined;
}

/** Local bash calls share one budget across a session, including servers between calls. */
export function macSession(session: string) {
	if (!enabled) return undefined;
	const tag = tagOf(session);
	let watch: ReturnType<typeof monitor> | undefined;
	return {
		async enter() {
			// The user may return to a branch chat whose worktree was removed.
			if (watch && !existsSync(join(folder, tag))) {
				await watch.stop();
				watch = undefined;
			}
			watch ??= monitor("session", tag, LIMIT);
			await watch.ready;
			return { prefix: watch.prefix, leave: watch.enter() };
		},
		async stop() {
			await watch?.stop();
		},
	};
}

/** A previous worker may have gone away after recording the identities of detached jobs. */
export function cleanMacSession(session: string) {
	return clean(join(folder, tagOf(session)));
}
