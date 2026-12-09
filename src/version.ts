import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// The package version, and nothing else: src/index.ts imports this module (and
// only this module) statically so `ssh-mcp --version` answers without loading
// ssh2, the MCP SDK or the tool graph. Keep it free of any import beyond node:
// builtins -- whatever this module pulls in, a broken install can crash
// `--version` on.
//
// Read from package.json at runtime so we never lie to MCP clients about what
// they're talking to (server.ts re-exports `version` for the McpServer info).
// package.json is always present in published npm packages (the files allow-list
// does not affect it) and at the repo root in dev. dist/server.js bundles this
// module and the CLI build reaches it through a split dist/chunk-<hash>.js;
// every one of those files sits directly in dist/, one level below the package
// root, as src/version.ts does, so the same ../package.json hop works for all.
//
// The read must never throw at import time: a throw here would crash `ssh-mcp
// --version` with a stack trace instead of an answer. A missing or unreadable
// package.json yields UNKNOWN_VERSION and a one-line stderr warning naming the
// path, so the failure is visible rather than silent.
export const UNKNOWN_VERSION = "0.0.0-unknown";

export function readPackageVersion(packageJsonPath: string): string {
  try {
    const parsed = JSON.parse(readFileSync(packageJsonPath, "utf8")) as { version?: unknown };
    if (typeof parsed.version === "string" && parsed.version) return parsed.version;
    console.error(`ssh-mcp: ${packageJsonPath} has no version string; reporting ${UNKNOWN_VERSION}`);
  } catch (err: unknown) {
    console.error(
      `ssh-mcp: could not read the version from ${packageJsonPath} (${err instanceof Error ? err.message : String(err)}); reporting ${UNKNOWN_VERSION}`,
    );
  }
  return UNKNOWN_VERSION;
}

export const version = readPackageVersion(join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"));
