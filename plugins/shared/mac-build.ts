// Build the bundled source on the Mac that runs the approved plugins, not in an npm hook.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, constants, lstatSync, mkdirSync, mkdtempSync, openSync, renameSync, rmSync } from "node:fs";
import { homedir, release } from "node:os";
import { join } from "node:path";
import { source } from "./mac-guard-source.ts";

const cache = join(homedir(), ".cache/ultimate-roam/mac-guard-v2");
const key = createHash("sha256").update(`${process.arch}:${release()}:${source}`).digest("hex");
const helper = join(cache, key);
// Keep the nested-host boundary stable across plugin updates, even under a custom Node launcher.
const protectedHost = Symbol.for("ultimate.mac.protected-cache");
const host = globalThis as { [protectedHost]?: number };
function protectHost() {
	mkdirSync(cache, { recursive: true, mode: 0o700 });
	const dir = lstatSync(cache);
	if (!dir.isDirectory() || dir.uid !== process.getuid!() || (dir.mode & 0o077) !== 0)
		throw new Error(`Expected a private cache owned by this user: ${cache}`);
	host[protectedHost] ??= openSync(cache, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
}

// A failure must not unload the worker's bash wrapper: report it in setup and refuse each guarded operation.
if (process.platform === "darwin") {
	try {
		protectHost();
	} catch (error) {
		console.error("Cannot mark this Pi as a protected host. Check permissions on the Mac guard cache.", error);
	}
}

function probe(path: string) {
	if (execFileSync(path, ["probe"], { timeout: 5000, encoding: "utf8", stdio: "pipe" }).trim() !== "ready")
		throw new Error("The native helper did not confirm support for macOS process identities.");
}

function build() {
	const cwd = mkdtempSync(join(cache, "build-"));
	try {
		const file = join(cwd, "guard");
		// No flags, include paths or toolchain from the project. Check first to avoid a GUI installer prompt.
		const env = { PATH: "/usr/bin:/bin", TMPDIR: cwd };
		execFileSync("/usr/bin/xcode-select", ["-p"], { cwd, env, timeout: 5000, stdio: "pipe" });
		execFileSync("/usr/bin/clang", ["-O2", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", file], {
			cwd,
			env,
			input: source,
			timeout: 30000,
			stdio: "pipe",
		});
		chmodSync(file, 0o700);
		probe(file);
		// Concurrent first starts can only publish complete, tested copies of the same build.
		renameSync(file, helper);
	} finally {
		rmSync(cwd, { force: true, recursive: true });
	}
}

let ready = false;
/** Setup checks before granting access; a worker on another Mac must check locally too. */
export function prepareMacGuard(): string {
	if (process.platform !== "darwin" || ready) return helper;
	try {
		protectHost();
		const file = lstatSync(helper, { throwIfNoEntry: false });
		if (!file) build();
		else {
			if (!file.isFile() || file.uid !== process.getuid!() || (file.mode & 0o777) !== 0o700)
				throw new Error(`Not a private executable: ${helper}`);
			probe(helper);
		}
		ready = true;
		return helper;
	} catch (cause) {
		throw new Error(
			`Mac resource guard unavailable. Check Apple's Command Line Tools (xcode-select --install) and ${cache}, then restart the Pi. ${String(cause)}`,
			{ cause },
		);
	}
}
