import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { find, shellQuote, shellQuoteAnyShell, tail } from "../ops.js";

// ---------------------------------------------------------------------------
// find() / tail() / shellQuote against a REAL POSIX shell and REAL GNU find, grep and tail.
//
// The unit tests in ops.test.ts pin the command strings; these pin what those strings DO.
// The "remote" is a local `sh -c`, run in a scratch directory with files of known sizes.
// `rcNoise` prepends what a login shell's rc file does on a non-tty exec (stty writing to
// stderr), so the empty-result paths are measured with that noise present.
// Skipped where no `sh` with GNU find is on PATH.
// ---------------------------------------------------------------------------

function probe(): boolean {
  const r = spawnSync("sh", ["-c", "find --version"], { encoding: "utf8" });
  return !r.error && r.status === 0 && r.stdout.includes("GNU findutils");
}
const haveShell = probe();

function localShellClient(cwd: string, opts: { rcNoise?: boolean } = {}) {
  const commands: string[] = [];
  const client = {
    exec: (command: string, cb: (err: Error | null, stream: unknown) => void) => {
      commands.push(command);
      const script = opts.rcNoise
        ? `echo "stty: 'standard input': Inappropriate ioctl for device" >&2; ${command}`
        : command;
      const r = spawnSync("sh", ["-s"], { cwd, input: script, encoding: "utf8" });
      const stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
      cb(null, stream);
      queueMicrotask(() => {
        if (r.stdout) stream.emit("data", Buffer.from(r.stdout));
        if (r.stderr) stream.stderr.emit("data", Buffer.from(r.stderr));
        stream.emit("close", r.status, r.signal ?? undefined);
      });
    },
  };
  return { client: client as never, commands };
}

describe.runIf(haveShell)("find / tail / shellQuote against a real sh", () => {
  let dir = "";
  const SIZES = [0, 1000, 500_000, 1_048_576, 1_048_577, 1_500_000];
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "ssh-mcp-ops-local-"));
    for (const n of SIZES) writeFileSync(join(dir, `f${n}`), Buffer.alloc(n));
    writeFileSync(join(dir, "empty.log"), "");
    writeFileSync(join(dir, "app.log"), "alpha\nbeta\n");
  });
  afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  const sizes = (paths: string[]) => paths.map((p) => Number(p.replace(/^.*\/f/, ""))).sort((a, b) => a - b);

  it("maxsize is an inclusive maximum in bytes: 1M keeps every file of at most 1 MiB", async () => {
    // `-size -1M` (the old pass-through) matched only the empty file: GNU find rounds each
    // size up to whole MiB before comparing.
    const { client } = localShellClient(dir);
    expect(sizes(await find(client, { path: ".", name: "f*", maxsize: "1M" }))).toEqual([0, 1000, 500_000, 1_048_576]);
    expect(sizes(await find(client, { path: ".", name: "f*", maxsize: "2M" }))).toEqual(SIZES);
    expect(sizes(await find(client, { path: ".", name: "f*", maxsize: "1000c" }))).toEqual([0, 1000]);
  });

  it("minsize is an inclusive minimum in bytes: 1M keeps every file of at least 1 MiB", async () => {
    const { client } = localShellClient(dir);
    expect(sizes(await find(client, { path: ".", name: "f*", minsize: "1M" }))).toEqual([
      1_048_576, 1_048_577, 1_500_000,
    ]);
    expect(sizes(await find(client, { path: ".", name: "f*", minsize: "1000c", maxsize: "1M" }))).toEqual([
      1000, 500_000, 1_048_576,
    ]);
    // 2w = 4 bytes, 1b = 512 bytes: units GNU-only before, exact bytes now.
    expect(sizes(await find(client, { path: ".", name: "f*", minsize: "2w", maxsize: "1b" }))).toEqual([]);
    expect(sizes(await find(client, { path: ".", name: "f*", minsize: "0" }))).toEqual(SIZES);
  });

  it("find with no match under rc noise returns [], and a missing path still throws find's error", async () => {
    const { client } = localShellClient(dir, { rcNoise: true });
    expect(await find(client, { path: ".", name: "nothing-matches-*" })).toEqual([]);
    await expect(find(client, { path: "./missing" })).rejects.toThrow(/missing.*No such file/);
  });

  it("tail under rc noise: an empty file and a grep with no match are empty results, not errors", async () => {
    const { client } = localShellClient(dir, { rcNoise: true });
    expect(await tail(client, "empty.log")).toBe("");
    expect(await tail(client, "app.log", 10, "gamma")).toBe("");
    expect(await tail(client, "app.log", 10, "BETA")).toBe("beta\n");
  });

  it("tail under rc noise: a missing file still throws tail's error, with and without grep", async () => {
    const { client } = localShellClient(dir, { rcNoise: true });
    await expect(tail(client, "missing.log")).rejects.toThrow(/tail: .*missing\.log/);
    await expect(tail(client, "missing.log", 10, "x")).rejects.toThrow(/tail: .*missing\.log/);
  });

  it.each(["x\\' ; echo INJECTED #", "foo\\", "a\\b'c\\", "\\\\'\\\\", "'$(echo pwned)`id`\"", "line1\nline2"])(
    "shellQuote and shellQuoteAnyShell(%j) each reach sh as exactly one argument",
    (value) => {
      for (const quote of [shellQuote, shellQuoteAnyShell]) {
        const r = spawnSync("sh", ["-s"], { input: `printf '%s|' ${quote(value)}\n`, encoding: "utf8" });
        expect(r.status).toBe(0);
        expect(r.stdout).toBe(`${value}|`);
      }
    },
  );
});
