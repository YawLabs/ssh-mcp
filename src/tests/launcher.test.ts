import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// bin/ssh-mcp.mjs runs on import -- it is a launcher, not a module with exports --
// so the only honest way to test it is to execute it and observe what it did.
// Each test builds a throwaway layout that mirrors the package:
//
//   <tmp>/bin/ssh-mcp.mjs   a copy of the REAL launcher (optionally with one
//                           constant patched, to reach a branch that would
//                           otherwise need a binary we cannot fabricate)
//   <tmp>/dist/index.js     a stub standing in for the server
//
// The launcher resolves its server as `new URL("../dist/index.js", import.meta.url)`,
// so the copy finds the stub. That keeps these tests independent of whether
// `dist/` has been built, and lets them assert WHICH path ran: the stub prints a
// marker, so its presence means the server ran and its absence means oam was
// spawned instead. The stub also reports its own pid and `process.versions.oam`,
// which is how a test tells "served in the launcher's process" apart from
// "handed off to a Node child that printed the same marker".
//
// `auto` ships preferring oam (AUTO_PREFERS_OAM = true in the launcher), so every
// execution case here runs the UNPATCHED launcher; makeLayout patches only
// OAM_MIN. "launcher: auto prefers oam" covers the shipped default end to end.
// The flag-false branch is unreachable in the shipped file, so it is covered by
// runtimePlan() alone, evaluated with the constant forced to false.
//
// Two pure decisions, runtimePlan() and pickNewest(), are ALSO evaluated straight
// from their source text, because their input matrices are too wide to pay a
// process per case. The execution tests next to them are what prove the
// launcher actually wires them.

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const LAUNCHER_SRC = join(REPO_ROOT, "bin", "ssh-mcp.mjs");
const isWin = process.platform === "win32";

const MARKER = "STUB_SERVER";
// argv1 pins the entry-point fix: the launcher must repoint process.argv[1] at
// the server before importing it, or a server that gates its bootstrap on being
// the process entry point loads and then never serves.
const STUB_SERVER = `console.log(${JSON.stringify(MARKER)} + " " + JSON.stringify({ argv1: process.argv[1], args: process.argv.slice(2), pid: process.pid, oam: process.versions.oam ?? null }));\n`;

/** The shipped declaration of the switch that makes `auto` prefer oam. */
const AUTO_PREFERS_OAM_DECL = /const AUTO_PREFERS_OAM = (?:true|false);/;

const layouts: string[] = [];
afterAll(() => {
  for (const dir of layouts) rmSync(dir, { recursive: true, force: true });
});

function makeLayout(opts: { oamMin?: string } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-launcher-"));
  layouts.push(dir);
  mkdirSync(join(dir, "bin"));
  mkdirSync(join(dir, "dist"));
  mkdirSync(join(dir, "home"));

  let src = readFileSync(LAUNCHER_SRC, "utf8");
  if (opts.oamMin) {
    const patched = src.replace(/const OAM_MIN = \[[^\]]*\];/, `const OAM_MIN = ${opts.oamMin};`);
    // Fail loudly rather than silently testing the unpatched launcher if the
    // constant is ever renamed or reformatted.
    expect(patched, "OAM_MIN patch did not apply -- did the constant move?").not.toBe(src);
    src = patched;
  }
  writeFileSync(join(dir, "bin", "ssh-mcp.mjs"), src);
  writeFileSync(join(dir, "dist", "index.js"), STUB_SERVER);
  return dir;
}

/** A directory containing one file, for PATH-discovery tests. */
function dirWith(layout: string, name: string, contents = ""): string {
  const dir = mkdtempSync(join(layout, "pathdir-"));
  writeFileSync(join(dir, name), contents);
  return dir;
}

/**
 * A PATH directory holding a runnable `node`: a hard link to the Node running
 * this suite, copied when a link cannot be made (another volume, or a
 * hardlink-protected file). A directory of its own rather than
 * dirname(process.execPath), which could also hold an oam this suite must not
 * discover.
 */
function nodeDir(layout: string): string {
  const dir = mkdtempSync(join(layout, "nodedir-"));
  const target = join(dir, isWin ? "node.exe" : "node");
  try {
    linkSync(process.execPath, target);
  } catch {
    copyFileSync(process.execPath, target);
    chmodSync(target, 0o755);
  }
  return dir;
}

interface RunOpts {
  /** SSH_MCP_RUNTIME, passed through verbatim -- case included. */
  mode?: string;
  pathDirs?: string[];
  oamBin?: string;
  /** OAM_INSTALL_DIR, the oam installer's install target. */
  oamInstallDir?: string;
  args?: string[];
  /**
   * Pose as an oam host by preloading a `process.versions.oam` key before the
   * launcher runs. oam publishes that key and Node does not, and it is the one
   * fact the launcher branches on, so this reaches the "already running on oam"
   * paths without needing a real oam on the box that runs the suite.
   */
  hostOam?: string;
  /** More ESM source to preload, after the `hostOam` pose. */
  preload?: string;
  /**
   * Make the Node running this suite answer the launcher's `oam --version`
   * probe with this text, so OAM_BIN=process.execPath passes for an oam. The
   * real `node --version` prints "v22.x.y", which carries no oam banner and is
   * passed over (see "launcher: a non-oam OAM_BIN"). Only that one probe is
   * patched, in the launcher process only: every other execFileSync is real,
   * and the spawned `<node> run ...` child gets no preload.
   */
  oamBinAnswers?: string;
}

/** The launcher's `--version` probe of the Node running this suite answers `text`. */
function poseNodeAsOam(text: string): string {
  return [
    'import poseCp from "node:child_process";',
    'import { syncBuiltinESMExports as poseSync } from "node:module";',
    "const poseReal = poseCp.execFileSync;",
    "poseCp.execFileSync = function (cmd, args, opts) {",
    `  if (cmd === ${JSON.stringify(process.execPath)} && args?.[0] === "--version") return ${JSON.stringify(text)};`,
    "  return poseReal.call(this, cmd, args, opts);",
    "};",
    "poseSync();",
    "",
  ].join("\n");
}

/** What oam itself prints for `--version`, at the floor. */
const OAM_AT_FLOOR = "oam 0.28.0\n";

/**
 * Preload: the launcher's FIRST spawn() targets a path that does not exist, so a
 * chosen oam that passed its --version probe then fails to start (the binary
 * deleted or replaced in between). Any later spawn -- a Node handoff -- is real.
 */
const FAIL_FIRST_SPAWN = [
  'import childProcess from "node:child_process";',
  'import { syncBuiltinESMExports } from "node:module";',
  "const realSpawn = childProcess.spawn;",
  "let failed = false;",
  "childProcess.spawn = function (cmd, args, opts) {",
  "  if (failed) return realSpawn.call(this, cmd, args, opts);",
  "  failed = true;",
  '  return realSpawn.call(this, cmd + ".does-not-exist", args, opts);',
  "};",
  "syncBuiltinESMExports();",
].join("\n");

function run(layout: string, opts: RunOpts = {}) {
  // Build the child env from scratch. A spread of process.env would carry the
  // real PATH (which has a working oam on a developer box) and, on Windows,
  // could leave both `Path` and `PATH` set with different values.
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v !== "string") continue;
    if (/^(path|oam_bin|oam_install_dir|ssh_mcp_runtime|userprofile|home|localappdata)$/i.test(k)) continue;
    env[k] = v;
  }
  env.PATH = (opts.pathDirs ?? []).join(delimiter);
  env.SSH_MCP_RUNTIME = opts.mode ?? "auto";
  // Point every "installed oam" location at an empty dir so discovery cannot
  // find the real oam that may be installed on this machine.
  env.USERPROFILE = join(layout, "home");
  env.HOME = join(layout, "home");
  env.LOCALAPPDATA = join(layout, "home");
  if (opts.oamBin) env.OAM_BIN = opts.oamBin;
  if (opts.oamInstallDir) env.OAM_INSTALL_DIR = opts.oamInstallDir;

  const posing =
    opts.hostOam === undefined
      ? ""
      : `Object.defineProperty(process.versions, "oam", { value: ${JSON.stringify(opts.hostOam)}, enumerable: true });\n`;
  const probe = opts.oamBinAnswers === undefined ? "" : poseNodeAsOam(opts.oamBinAnswers);
  const source = `${posing}${probe}${opts.preload ?? ""}`;
  const preload = source ? ["--import", `data:text/javascript,${encodeURIComponent(source)}`] : [];

  const r = spawnSync(process.execPath, [...preload, join(layout, "bin", "ssh-mcp.mjs"), ...(opts.args ?? [])], {
    env,
    encoding: "utf8",
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", pid: r.pid };
}

interface StubPayload {
  argv1: string;
  args: string[];
  pid: number;
  oam: string | null;
}

function stubPayload(stdout: string): StubPayload {
  const line = stdout.split("\n").find((l) => l.startsWith(MARKER));
  expect(line, `expected the stub server to run; stdout was: ${JSON.stringify(stdout)}`).toBeTruthy();
  return JSON.parse((line as string).slice(MARKER.length + 1));
}

/** A path that does not exist, for OAM_BIN. */
function missing(layout: string): string {
  return join(layout, "no-such-dir", isWin ? "oam.exe" : "oam");
}

describe("launcher: in-process fallback", () => {
  it("runs the server in this process when SSH_MCP_RUNTIME=node", () => {
    const r = run(makeLayout(), { mode: "node" });
    expect(r.status).toBe(0);
    expect(stubPayload(r.stdout).pid, "a Node host serves node mode in its own process").toBe(r.pid);
    expect(r.stderr).toBe("");
  });

  it("repoints process.argv[1] at the server before importing it", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "node" });
    expect(stubPayload(r.stdout).argv1).toBe(join(layout, "dist", "index.js"));
  });

  it("passes host-supplied args through to the server", () => {
    const r = run(makeLayout(), { mode: "node", args: ["--version", "extra"] });
    expect(stubPayload(r.stdout).args).toEqual(["--version", "extra"]);
  });

  it("falls back silently in auto mode when no oam is found", () => {
    const r = run(makeLayout(), { mode: "auto" });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(MARKER);
    // Nothing was skipped, so there is nothing worth saying.
    expect(r.stderr).toBe("");
  });

  it("reports a broken install with its own diagnostic, not a raw stack trace", () => {
    // dist/index.js missing: the bare import() in runInProcess rejects. The
    // in-process plan used to await it unguarded, so an ESM top-level rejection
    // replaced the launcher's message with Node's stack trace.
    const layout = makeLayout();
    rmSync(join(layout, "dist", "index.js"));
    const r = run(layout, { mode: "node" });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/^ssh-mcp: could not load the server \(.*\)$/m);
    expect(r.stderr).not.toMatch(/^\s+at /m);
  });

  it("reports a broken install on a supported oam host without calling it a Node fallback", () => {
    // An oam host at the floor serves itself in-process: that is neither a
    // fallback nor Node, and the diagnostic used to say "fallback to Node failed".
    const layout = makeLayout();
    rmSync(join(layout, "dist", "index.js"));
    const r = run(layout, { mode: "auto", hostOam: "0.28.0" });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/^ssh-mcp: could not load the server \(.*\)$/m);
    expect(r.stderr).not.toMatch(/fallback|Node/);
  });

  it("reads SSH_MCP_RUNTIME case-insensitively", () => {
    // OAM_BIN is usable, so an oam-preferring `auto` reading would spawn it and
    // the stub would never run. Only a `node` reading of "NODE" serves in-process.
    const r = run(makeLayout(), {
      mode: "NODE",
      oamBin: process.execPath,
      oamBinAnswers: OAM_AT_FLOOR,
    });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(stubPayload(r.stdout).pid).toBe(r.pid);
    // Read as `node`, OAM_BIN is ignored without comment; read as the shipped
    // `auto`, the launcher would have spawned it and the stub would not have run.
    expect(r.stderr).toBe("");
  });
});

describe("launcher: oam mode is a hard requirement", () => {
  it("exits 1 and does not start a server when no oam is found", () => {
    const r = run(makeLayout(), { mode: "oam" });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain(MARKER);
    expect(r.stderr).toMatch(/no usable oam \(0\.28\.0 or newer\) was found/);
    expect(r.stderr).toMatch(/Install oam from https:\/\/oamjs\.org/);
  });

  it("is case-insensitive too", () => {
    const r = run(makeLayout(), { mode: "OAM" });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/SSH_MCP_RUNTIME=oam but no usable oam/);
  });

  it("ignores surrounding whitespace", () => {
    // Untrimmed, " oam " read as `auto`, which is Node: it served in-process
    // and told the user to set the SSH_MCP_RUNTIME=oam they had already set.
    const r = run(makeLayout(), { mode: " oam " });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/SSH_MCP_RUNTIME=oam but no usable oam/);
    expect(r.stdout).not.toContain(MARKER);
  });
});

describe("launcher: version gate distinguishes unreadable from old", () => {
  // An OAM_BIN that exists but cannot be executed: a plain text file. execFileSync
  // rejects it on every platform (EINVAL/UNKNOWN on Windows, EACCES/ENOEXEC on
  // POSIX), so oamVersion returns null -- the "could not be read" case.
  function unexecutable(layout: string): string {
    const p = join(layout, "not-a-binary.txt");
    writeFileSync(p, "definitely not an executable\n");
    return p;
  }

  it("reports an unexecutable oam as unreadable, never as old", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "auto", oamBin: unexecutable(layout) });
    expect(r.stderr).toMatch(/could not be run, or did not report a version/);
    // The regression this pins: every one of these causes was reported as
    // "older than oam 0.9.0" (what it used to say), sending the user to `oam self-update`.
    expect(r.stderr).not.toMatch(/older than/);
    expect(r.stderr).not.toMatch(/self-update/);
    // Not fatal in auto mode.
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(MARKER);
  });

  it("gives the unreadable case an executable-binary remedy in oam mode", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "oam", oamBin: unexecutable(layout) });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/Check that it is an executable oam binary/);
    expect(r.stderr).not.toMatch(/self-update/);
  });

  it("reports a genuinely old oam as old, with the version it detected", () => {
    // A real executable that answers as oam at the floor, with the floor raised
    // above it, so the real "too old" branch runs.
    const layout = makeLayout({ oamMin: "[99, 0, 0]" });
    const r = run(layout, { mode: "auto", oamBin: process.execPath, oamBinAnswers: OAM_AT_FLOOR });
    expect(r.stderr).toMatch(/is oam \d+\.\d+\.\d+, older than 99\.0\.0/);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(MARKER);
  });

  it("tells the old case to self-update, and exits 1 in oam mode", () => {
    const layout = makeLayout({ oamMin: "[99, 0, 0]" });
    const r = run(layout, { mode: "oam", oamBin: process.execPath, oamBinAnswers: OAM_AT_FLOOR });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/self-update/);
    expect(r.stderr).not.toMatch(/could not be run/);
  });
});

describe("launcher: a bad OAM_BIN is named, and discovery carries on", () => {
  it("names an OAM_BIN that does not exist instead of falling back silently", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "auto", oamBin: missing(layout) });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(r.stdout).toContain(MARKER);
    expect(r.stderr).toMatch(/^ssh-mcp: OAM_BIN=.*does not exist; using Node instead\.$/m);
  });

  it("gives a missing OAM_BIN its own remedy in oam mode", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "oam", oamBin: missing(layout) });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/OAM_BIN=.*does not exist/);
    expect(r.stderr).toMatch(/Point OAM_BIN at an existing oam binary/);
  });

  it("still discovers an oam on PATH past an OAM_BIN that does not exist", () => {
    // The discovered oam is an empty file, so it cannot run either (no exec bit
    // on POSIX, not a PE image on Windows) -- but the message naming it proves
    // discovery was reached. The old launcher stopped at OAM_BIN and never looked.
    const layout = makeLayout();
    const name = isWin ? "oam.exe" : "oam";
    const exeDir = dirWith(layout, name, "");
    const r = run(layout, { mode: "oam", oamBin: missing(layout), pathDirs: [exeDir] });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/OAM_BIN=.*does not exist/);
    expect(r.stderr).toContain(`${join(exeDir, name)} could not be run`);
  });
});

/**
 * An OAM_BIN that runs and prints a version but is not oam: the real Node,
 * unposed, which prints "v22.x.y". The probe needs oam's own banner, so it is
 * passed over like an unreadable binary instead of clearing the floor and being
 * spawned as `<node> run dist/index.js`, which dies with no Node fallback
 * because the spawn itself succeeded. Both cases fail against the old probe,
 * which read any x.y.z.
 */
describe("launcher: a non-oam OAM_BIN", () => {
  it("auto passes it over, says so, and serves on Node in-process", () => {
    const r = run(makeLayout(), { mode: "auto", oamBin: process.execPath });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(stubPayload(r.stdout).pid, "served in-process, not by a spawned child").toBe(r.pid);
    expect(r.stderr).toMatch(
      /^ssh-mcp: OAM_BIN=.* could not be run, or did not report a version this launcher understands; using Node instead\.$/m,
    );
    expect(r.stderr).not.toMatch(/older than/);
  });

  it("SSH_MCP_RUNTIME=oam refuses it rather than spawning it", () => {
    const r = run(makeLayout(), { mode: "oam", oamBin: process.execPath });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain(MARKER);
    expect(r.stderr).toMatch(/SSH_MCP_RUNTIME=oam but no usable oam/);
    expect(r.stderr).toMatch(/Check that it is an executable oam binary/);
    expect(r.stderr).not.toMatch(/self-update/);
  });
});

describe("launcher: spawning oam", () => {
  // process.execPath, posing as oam, passes the version gate, so the launcher
  // spawns it as `<node> run <server> --`. Node has no script named "run" and
  // exits non-zero; what matters is that the stub never ran, i.e. the spawn
  // path was taken.
  it("spawns a usable oam instead of running the server in-process (SSH_MCP_RUNTIME=oam)", () => {
    // `auto` spawns it too; that row lives in "launcher: auto prefers oam" below.
    const r = run(makeLayout(), { mode: "oam", oamBin: process.execPath, oamBinAnswers: OAM_AT_FLOOR });
    expect(r.stdout).not.toContain(MARKER);
    expect(r.status).not.toBe(0);
    expect(r.stderr).not.toMatch(/^ssh-mcp: /m);
  });
});

type Plan = "in-process" | "discover" | "handoff-node";
type RuntimePlan = (ctx: { mode: string; hostOam: string | undefined }) => Plan;
type Candidate = { path: string; version: number[] | null };
type PickNewest = (candidates: Candidate[]) => Candidate | null;

/**
 * Pull named declarations out of the launcher source and evaluate them, without
 * executing the launcher.
 *
 * Extracting the text exercises the shipped logic rather than a copy that can
 * drift, and a failed extraction is a loud assertion, not a silent skip -- the
 * same contract as the OAM_MIN patch in makeLayout.
 */
function extract(patterns: RegExp[]): string {
  const source = readFileSync(LAUNCHER_SRC, "utf8");
  return patterns
    .map((pattern) => {
      const match = source.match(pattern);
      if (!match) throw new Error(`could not extract ${pattern} from bin/ssh-mcp.mjs -- renamed or reformatted?`);
      return match[0];
    })
    .join("\n");
}

const OAM_MIN_DECL = /const OAM_MIN = \[[^\]]*\];/;
const ATLEAST_DECL = /function atLeast\(v, min\) \{[\s\S]*?\n\}/;

/**
 * runtimePlan as shipped, or -- given a boolean -- with AUTO_PREFERS_OAM forced
 * to it, which is how the branch the shipped value does not take (today the
 * flag-false, Node-only `auto`) stays under test.
 */
function loadRuntimePlan(autoPrefersOam?: boolean): RuntimePlan {
  const shipped = extract([AUTO_PREFERS_OAM_DECL]);
  const pieces = extract([
    OAM_MIN_DECL,
    /function parseVersion\(text\) \{[\s\S]*?\n\}/,
    ATLEAST_DECL,
    /function runtimePlan\(\{ mode, hostOam \}\) \{[\s\S]*?\n\}/,
  ]);
  const flag = autoPrefersOam === undefined ? shipped : `const AUTO_PREFERS_OAM = ${autoPrefersOam};`;
  return new Function(`${flag}\n${pieces}\nreturn runtimePlan;`)() as RuntimePlan;
}

function loadPickNewest(): { pickNewest: PickNewest; floor: number[] } {
  const pieces = extract([OAM_MIN_DECL, ATLEAST_DECL, /function pickNewest\(candidates\) \{[\s\S]*?\n\}/]);
  return new Function(`${pieces}\nreturn { pickNewest, floor: OAM_MIN };`)() as {
    pickNewest: PickNewest;
    floor: number[];
  };
}

describe("launcher: runtimePlan() as shipped -- auto prefers oam", () => {
  const runtimePlan = loadRuntimePlan();
  const BELOW = [
    "0.27.1",
    "0.27.0",
    "0.27.0-dev",
    "0.26.0",
    "0.25.0",
    "0.24.0",
    "0.23.1",
    "0.23.0",
    "0.22.0",
    "0.21.1",
    "0.21.0",
    "0.20.2",
    "0.20.1",
    "0.19.5",
    "0.9.0",
  ];
  const AT_OR_ABOVE = ["0.28.0", "0.28.1", "1.0.0"];

  it("ships with AUTO_PREFERS_OAM = true", () => {
    // oam 0.21.1 closed the node:crypto gaps that made this false (YawLabs/oam#489),
    // so `auto` prefers oam again, as it originally did. Going back to false is
    // deliberate: update this case, the README and CLAUDE.md with it.
    expect(extract([AUTO_PREFERS_OAM_DECL])).toBe("const AUTO_PREFERS_OAM = true;");
  });

  it("discovers an oam on a Node host, where process.versions has no oam key", () => {
    // "", "AUTO" is lowercased by the caller; any value that is neither `oam`
    // nor `node` behaves as `auto`.
    for (const mode of ["auto", "bogus", ""]) {
      expect(runtimePlan({ mode, hostOam: undefined }), `mode=${mode}`).toBe("discover");
    }
  });

  it("serves auto in-process on an oam host at or above the floor", () => {
    for (const mode of ["auto", "bogus", ""]) {
      for (const hostOam of AT_OR_ABOVE) {
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe("in-process");
      }
    }
  });

  it("discovers from an oam host below the floor, whatever the mode", () => {
    for (const mode of ["auto", "bogus"]) {
      for (const hostOam of [...BELOW, "dev", ""]) {
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe("discover");
      }
    }
  });

  it("leaves SSH_MCP_RUNTIME=oam exactly as it was", () => {
    for (const hostOam of AT_OR_ABOVE) expect(runtimePlan({ mode: "oam", hostOam })).toBe("in-process");
    for (const hostOam of [...BELOW, undefined, "", "dev"])
      expect(runtimePlan({ mode: "oam", hostOam })).toBe("discover");
  });

  it("leaves SSH_MCP_RUNTIME=node exactly as it was", () => {
    expect(runtimePlan({ mode: "node", hostOam: undefined })).toBe("in-process");
    for (const hostOam of [...BELOW, ...AT_OR_ABOVE])
      expect(runtimePlan({ mode: "node", hostOam })).toBe("handoff-node");
  });
});

describe("launcher: runtimePlan() with AUTO_PREFERS_OAM = false", () => {
  // The non-default branch, kept under test the way the flipped default was
  // before it flipped back. With the flag false, every mode except `oam` plans
  // exactly as `node` does; `oam` is untouched.
  const runtimePlan = loadRuntimePlan(false);

  it("moves every mode except `oam` to Node on an oam host, whatever its version", () => {
    for (const mode of ["auto", "bogus"]) {
      for (const hostOam of ["0.28.0", "0.27.0", "0.26.0", "0.25.0", "0.23.1", "0.20.2", "0.9.0", "dev", ""]) {
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe("handoff-node");
      }
    }
    for (const mode of ["auto", "bogus"]) {
      expect(runtimePlan({ mode, hostOam: undefined }), `mode=${mode}`).toBe("in-process");
    }
  });

  it("leaves SSH_MCP_RUNTIME=oam exactly as it was", () => {
    // The switch governs `auto` only: an explicit `oam` still serves on an oam at
    // or above the floor and discovers one otherwise.
    for (const hostOam of ["0.28.0", "0.28.1", "0.100.0", "1.0.0", "0.29.0-dev"]) {
      expect(runtimePlan({ mode: "oam", hostOam }), `hostOam=${hostOam}`).toBe("in-process");
    }
    for (const hostOam of [
      // A pre-release of the floor release precedes it (semver), so it is below.
      "0.28.0-dev",
      "0.27.1",
      "0.27.0",
      "0.27.0-dev",
      "0.26.1",
      "0.26.0",
      "0.25.1",
      "0.24.1",
      "0.24.0",
      "0.23.1",
      "0.23.0",
      "0.22.0",
      "0.21.1",
      "0.21.0",
      "0.20.2",
      "0.9.0",
      "0.8.2",
      "0.0.1",
      undefined,
      "",
      "dev",
    ]) {
      expect(runtimePlan({ mode: "oam", hostOam }), `hostOam=${hostOam}`).toBe("discover");
    }
  });

  it("never serves in-process on a host oam below the floor", () => {
    // Below the floor an oam host never serves, in any mode: an oam older than
    // 0.9.0 runs this server's CLI arguments through a shell, and anything older
    // than the latest release is not what the server is verified on.
    for (const mode of ["auto", "oam"]) {
      // Everything before 0.28.0 sat at or above earlier floors; it is below this one.
      for (const hostOam of [
        "0.27.1",
        "0.27.0",
        "0.27.0-dev",
        "0.26.1",
        "0.26.0",
        "0.26.0-dev",
        "0.25.1",
        "0.25.0",
        "0.25.0-dev",
        "0.24.1",
        "0.24.0",
        "0.24.0-dev",
        "0.23.1",
        "0.23.1-dev",
        "0.23.0",
        "0.23.0-dev",
        "0.22.1",
        "0.22.0",
        "0.21.1",
        "0.21.1-dev",
        "0.21.0",
        "0.21.0-dev",
        "0.20.9",
        "0.20.2",
        "0.20.0",
        "0.19.5",
        "0.19.0-dev",
        "0.18.0",
        "0.15.2",
        "0.9.0",
        "0.8.2",
        "0.0.1",
      ]) {
        const expected = mode === "oam" ? "discover" : "handoff-node";
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe(expected);
      }
    }
  });

  it("serves auto in-process and discovers for oam on Node, where process.versions has no oam key", () => {
    // An unreadable value must not count as "new enough" either: that would
    // skip discovery on a host that never proved it is a supported oam. On Node
    // (no oam key) the flag governs: `auto` serves in-process, `oam` discovers.
    for (const mode of ["auto", "oam"]) {
      const expected = mode === "oam" ? "discover" : "in-process";
      expect(runtimePlan({ mode, hostOam: undefined }), `mode=${mode}`).toBe(expected);
    }
    // A host key that exists but is unreadable still means THIS process IS oam,
    // so the flag-false `auto` moves to Node rather than serving there unproven,
    // while `oam` proves it by discovery.
    for (const hostOam of ["", "dev"]) {
      expect(runtimePlan({ mode: "oam", hostOam }), `oam hostOam=${hostOam}`).toBe("discover");
      expect(runtimePlan({ mode: "auto", hostOam }), `auto hostOam=${hostOam}`).toBe("handoff-node");
    }
  });

  it("runs SSH_MCP_RUNTIME=node on Node: in-process on a Node host, handed off from any oam host", () => {
    expect(runtimePlan({ mode: "node", hostOam: undefined })).toBe("in-process");
    for (const hostOam of ["0.8.2", "0.20.2", "0.28.0", "1.0.0", "dev"]) {
      expect(runtimePlan({ mode: "node", hostOam }), `hostOam=${hostOam}`).toBe("handoff-node");
    }
  });
});

describe("launcher: runtimePlan() with AUTO_PREFERS_OAM = true (the shipped default)", () => {
  const runtimePlan = loadRuntimePlan(true);

  it("serves in-process when already hosted on an oam at or above the floor", () => {
    // The bug this exists for: a host that launches `oam run bin/ssh-mcp.mjs`
    // got a SECOND oam, because the launcher discovered and spawned one without
    // asking what it was already running on. `auto` and `oam` both have to take
    // the shortcut -- `oam` demands oam, and the host already is one.
    //
    // 0.28.0 pins the floor as inclusive (it IS the supported release), and
    // 0.100.0 pins a numeric compare: it sorts BEFORE 0.28.0 as a string, so a
    // compare over the raw text would treat a newer oam as too old. A 0.28.0
    // pre-release ranks below the floor here (atLeast), so 0.29.0-dev serves.
    for (const mode of ["auto", "oam"]) {
      for (const hostOam of ["0.28.0", "0.28.1", "0.29.0", "0.100.0", "1.0.0", "0.29.0-dev"]) {
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe("in-process");
      }
    }
  });

  it("never serves in-process on a host oam below the floor", () => {
    for (const mode of ["auto", "oam"]) {
      for (const hostOam of [
        "0.27.1",
        "0.27.0",
        "0.27.0-dev",
        "0.28.0-dev",
        "0.26.1",
        "0.26.0",
        "0.26.0-dev",
        "0.25.1",
        "0.25.0",
        "0.25.0-dev",
        "0.24.0",
        "0.23.1",
        "0.23.0",
        "0.22.0",
        "0.21.1",
        "0.21.0",
        "0.20.2",
        "0.19.5",
        "0.9.0",
        "0.8.2",
      ]) {
        expect(runtimePlan({ mode, hostOam }), `mode=${mode} hostOam=${hostOam}`).toBe("discover");
      }
    }
  });
});

describe("launcher: pickNewest()", () => {
  const { pickNewest, floor } = loadPickNewest();
  const at = (path: string, version: number[] | null): Candidate => ({ path, version });

  it("pins the floor to the latest oam release", () => {
    expect(floor).toEqual([0, 28, 0]);
  });

  it("takes the newest usable oam, not the first one found", () => {
    // The bug: discovery stopped at the first binary that existed, so an older
    // copy in an earlier location (the installed dir is searched before PATH)
    // hid a newer one later.
    const chosen = pickNewest([at("installed", [0, 28, 0]), at("path-a", [0, 28, 1]), at("path-b", [0, 27, 1])]);
    expect(chosen?.path).toBe("path-a");
  });

  it("compares numerically and keeps search order on a tie", () => {
    expect(pickNewest([at("a", [0, 28, 0]), at("b", [0, 100, 0])])?.path).toBe("b");
    expect(pickNewest([at("first", [0, 28, 0]), at("second", [0, 28, 0])])?.path).toBe("first");
  });

  it("skips binaries below the floor or with no readable version", () => {
    expect(pickNewest([at("old", [0, 9, 0]), at("broken", null), at("good", [0, 28, 0])])?.path).toBe("good");
    expect(pickNewest([at("old", [0, 27, 1]), at("broken", null)])).toBeNull();
    expect(pickNewest([])).toBeNull();
  });
});

describe("launcher: oamBanner()", () => {
  // Extracted per call, not at collection time, so a missing function fails
  // these two cases instead of the whole file.
  const oamBanner = (text: string): number[] | null =>
    new Function(
      `${extract([/function parseVersion\(text\) \{[\s\S]*?\n\}/, /function oamBanner\(text\) \{[\s\S]*?\n\}/])}\nreturn oamBanner;`,
    )()(text);

  it("reads oam's own banner, including a pre-release and a later line", () => {
    expect(oamBanner("oam 0.28.0\n")).toEqual([0, 28, 0]);
    expect(oamBanner("oam 0.20.0-rc.1\r\n")).toEqual([0, 20, 0]);
    expect(oamBanner("warning: something\noam 1.2.3\n")).toEqual([1, 2, 3]);
  });

  it("rejects a version that is not oam's banner", () => {
    expect(oamBanner("v22.22.2\n")).toBeNull(); // node
    expect(oamBanner("Terraform v1.9.0\n")).toBeNull();
    expect(oamBanner("not oam 0.28.0\n")).toBeNull();
    expect(oamBanner("")).toBeNull();
  });
});

describe("launcher: already hosted on oam", () => {
  // The unit tests above prove the decision; these prove the launcher WIRES it
  // -- that the call site actually reads `process.versions.oam` -- which no
  // amount of testing runtimePlan in isolation can.
  //
  // OAM_BIN is pinned to the Node running this suite, exactly as in "spawns a
  // usable oam instead of running the server in-process" above, which is the
  // control for these: same layout, same OAM_BIN, no preload, and the stub must
  // NOT run. With the preload the only thing that changed is the host, so a
  // stub that runs here was served in-process rather than by a nested runtime.
  //
  // Each case boots one or two Node processes, and a bare Node start has been
  // measured in whole seconds on a contended Windows box.
  const TIMEOUT_MS = 45_000;

  for (const mode of ["auto", "oam"] as const) {
    it(
      `serves in-process instead of spawning a nested oam (SSH_MCP_RUNTIME=${mode})`,
      () => {
        // Both modes take the shortcut now that `auto` prefers oam again.
        const layout = makeLayout();
        const r = run(layout, {
          mode,
          hostOam: "0.28.0",
          oamBin: process.execPath,
          oamBinAnswers: OAM_AT_FLOOR,
          args: ["--version", "extra"],
        });
        expect(r.status, JSON.stringify(r)).toBe(0);
        const payload = stubPayload(r.stdout);
        // Same entry-point repoint and argv passthrough as the Node fallback:
        // it is the same runInProcess, not a second copy of it.
        expect(payload.argv1).toBe(join(layout, "dist", "index.js"));
        expect(payload.args).toEqual(["--version", "extra"]);
        expect(payload.pid).toBe(r.pid);
        expect(payload.oam).toBe("0.28.0");
        // No discovery ran, so there is no discovery diagnostic.
        expect(r.stderr).toBe("");
      },
      TIMEOUT_MS,
    );
  }

  it(
    "treats SSH_MCP_RUNTIME=oam as satisfied by the host, with no oam binary to discover",
    () => {
      // PATH, OAM_BIN and every installed location are empty, which on Node is
      // the "no usable oam" hard failure. On an oam host at the floor that
      // requirement is already met.
      const r = run(makeLayout(), { mode: "oam", hostOam: "0.28.0" });
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(r.stdout).toContain(MARKER);
      expect(r.stderr).not.toMatch(/no usable oam/);
    },
    TIMEOUT_MS,
  );

  it(
    "still discovers and spawns when the host oam is below the floor",
    () => {
      const r = run(makeLayout(), {
        mode: "auto",
        hostOam: "0.20.2",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
      });
      expect(r.stdout, `a below-floor host must not shortcut, got ${JSON.stringify(r)}`).not.toContain(MARKER);
      expect(r.status).not.toBe(0);
      // The spawned child failed, not the launcher: every launcher diagnostic
      // starts with `ssh-mcp: `.
      expect(r.stderr).not.toMatch(/^ssh-mcp: /m);
    },
    TIMEOUT_MS,
  );
});

describe("launcher: an oam host below the floor never serves", () => {
  // Each of these used to serve the server on the old host itself. A handoff to
  // Node is visible in the stub's payload: a different pid from the launcher,
  // and no `process.versions.oam` (the pose is a preload on the launcher only).
  const TIMEOUT_MS = 45_000;

  it(
    "hands off to Node on PATH when no oam is found at all",
    () => {
      const layout = makeLayout();
      const r = run(layout, { mode: "auto", hostOam: "0.9.0", oamBin: missing(layout), pathDirs: [nodeDir(layout)] });
      expect(r.status, JSON.stringify(r)).toBe(0);
      const payload = stubPayload(r.stdout);
      expect(payload.pid, "served by a child, not on the old host").not.toBe(r.pid);
      expect(payload.oam).toBeNull();
      expect(r.stderr).toMatch(
        /this process is oam 0\.9\.0, older than 0\.28\.0, and no newer oam was found; running on .*node(\.exe)? instead/,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "passes over an oam 0.27.1 host and an oam 0.27.1 OAM_BIN alike: one minor short is too old",
    () => {
      // 0.27.1 cleared the previous floor (0.27.0). With the floor at 0.28.0 an
      // oam 0.27.1 host must not serve in-process, and an OAM_BIN answering
      // `oam 0.27.1` must be passed over rather than spawned. (A patch above
      // the previous floor also pins the patch-position compare.)
      const layout = makeLayout();
      const r = run(layout, {
        mode: "auto",
        hostOam: "0.27.1",
        oamBin: process.execPath,
        oamBinAnswers: "oam 0.27.1\n",
        pathDirs: [nodeDir(layout)],
      });
      expect(r.status, JSON.stringify(r)).toBe(0);
      const payload = stubPayload(r.stdout);
      expect(payload.pid, "served by a child, not on the 0.27.1 host").not.toBe(r.pid);
      expect(payload.oam).toBeNull();
      expect(r.stderr).toMatch(/OAM_BIN=.* is oam 0\.27\.1, older than 0\.28\.0/);
      expect(r.stderr).toMatch(/this process is oam 0\.27\.1, older than 0\.28\.0, and no newer oam was found/);
    },
    TIMEOUT_MS,
  );

  it(
    "serves in-process on an oam 0.28.0 host, the floor itself",
    () => {
      const layout = makeLayout();
      const r = run(layout, { mode: "auto", hostOam: "0.28.0", oamBin: missing(layout), pathDirs: [nodeDir(layout)] });
      expect(r.status, JSON.stringify(r)).toBe(0);
      const payload = stubPayload(r.stdout);
      expect(payload.pid, "served in-process on the host").toBe(r.pid);
      expect(payload.oam).toBe("0.28.0");
      expect(r.stderr).toBe("");
    },
    TIMEOUT_MS,
  );

  it(
    "hands off to Node when the only oam found is also too old",
    () => {
      // The floor raised above the oam that OAM_BIN poses as makes it a real,
      // runnable, too-old oam -- and makes the posed host too old as well.
      const layout = makeLayout({ oamMin: "[99, 0, 0]" });
      const r = run(layout, {
        mode: "auto",
        hostOam: "1.0.0",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
        pathDirs: [nodeDir(layout)],
      });
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(stubPayload(r.stdout).pid).not.toBe(r.pid);
      expect(r.stderr).toMatch(/is oam \d+\.\d+\.\d+, older than 99\.0\.0/);
    },
    TIMEOUT_MS,
  );

  it(
    "refuses to serve when there is no Node on PATH either",
    () => {
      // The shipped launcher, on purpose: with no Node to move to, auto on a
      // below-floor host still looks for a newer oam before giving up.
      const layout = makeLayout();
      const r = run(layout, { mode: "auto", hostOam: "0.9.0", oamBin: missing(layout) });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stdout, "nothing may be served").not.toContain(MARKER);
      expect(r.stderr).toMatch(/no Node was found on PATH/);
      expect(r.stderr).toMatch(/oam self-update/);
    },
    TIMEOUT_MS,
  );

  it(
    "exits 1 under SSH_MCP_RUNTIME=oam rather than handing off to Node",
    () => {
      const layout = makeLayout();
      const r = run(layout, { mode: "oam", hostOam: "0.9.0", pathDirs: [nodeDir(layout)] });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stdout).not.toContain(MARKER);
      expect(r.stderr).toMatch(/SSH_MCP_RUNTIME=oam but no usable oam/);
    },
    TIMEOUT_MS,
  );

  it(
    "still falls back to Node when the chosen oam fails to spawn",
    () => {
      // The chosen binary passed its --version probe and then could not be
      // spawned (deleted or replaced in between). A failed spawn emits 'error'
      // and then 'close' with the negative errno -- never 'exit' -- and a handoff
      // from an oam host waits for 'close', so an unguarded close handler exited
      // the launcher mid-fallback and nothing served. The preload makes the
      // FIRST spawn target a path that does not exist; the Node fallback, the
      // second spawn, runs for real.
      const layout = makeLayout();
      const r = run(layout, {
        mode: "auto",
        hostOam: "0.9.0",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
        pathDirs: [nodeDir(layout)],
        preload: FAIL_FIRST_SPAWN,
      });
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(r.stderr).toMatch(/^ssh-mcp: failed to launch oam at .*; using Node instead\.$/m);
      // A newer oam WAS found; it just would not start. The handoff note must
      // not then claim that nothing was found.
      expect(r.stderr).toMatch(
        /older than 0\.28\.0, and the newer oam would not start; running on .*node(\.exe)? instead/,
      );
      expect(r.stderr).not.toMatch(/no newer oam was found/);
      const payload = stubPayload(r.stdout);
      expect(payload.pid, "the Node fallback must still serve, in a child").not.toBe(r.pid);
      expect(payload.oam).toBeNull();
    },
    TIMEOUT_MS,
  );
});

describe("launcher: a chosen runtime that fails to spawn", () => {
  const TIMEOUT_MS = 45_000;

  it(
    "exits 1 under SSH_MCP_RUNTIME=oam rather than serving on Node",
    () => {
      // Node host, so `auto` would serve in-process from here. oam mode is a hard
      // requirement: an oam that passed the probe but would not start is fatal.
      const r = run(makeLayout(), {
        mode: "oam",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
        preload: FAIL_FIRST_SPAWN,
      });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stderr).toMatch(/^ssh-mcp: failed to launch oam at .*\)$/m);
      expect(r.stderr).not.toMatch(/using Node instead/);
      expect(r.stdout, "nothing may be served").not.toContain(MARKER);
    },
    TIMEOUT_MS,
  );

  it(
    "serves in-process on a Node host under auto",
    () => {
      const r = run(makeLayout(), {
        mode: "auto",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
        preload: FAIL_FIRST_SPAWN,
      });
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(r.stderr).toMatch(/^ssh-mcp: failed to launch oam at .*; using Node instead\.$/m);
      expect(stubPayload(r.stdout).pid, "the fallback serves in the launcher's own process").toBe(r.pid);
    },
    TIMEOUT_MS,
  );

  it(
    "reports a broken install from that fallback with its own diagnostic, not a stack trace",
    () => {
      // The fallback's import() rejects, so the async onLaunchFailed handler
      // rejects; launchChild must hand that to fallbackFailed.
      const layout = makeLayout();
      rmSync(join(layout, "dist", "index.js"));
      const r = run(layout, {
        mode: "auto",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
        preload: FAIL_FIRST_SPAWN,
      });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stderr).toMatch(/^ssh-mcp: could not load the server \(.*\)$/m);
      expect(r.stderr).not.toMatch(/^\s+at /m);
    },
    TIMEOUT_MS,
  );

  it(
    "names a `node` on PATH that cannot be executed and exits 1",
    () => {
      // findNodeOnPath only checks existence, so a DIRECTORY named node(.exe)
      // is picked and then fails to spawn.
      const layout = makeLayout();
      const bogus = mkdtempSync(join(layout, "bogusnode-"));
      mkdirSync(join(bogus, isWin ? "node.exe" : "node"));
      const r = run(layout, { mode: "node", hostOam: "0.28.0", pathDirs: [bogus] });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stderr).toMatch(/^ssh-mcp: failed to launch Node at .*bogusnode-[^\\/]*[\\/]node(\.exe)? \(.*\)$/m);
      expect(r.stdout).not.toContain(MARKER);
    },
    TIMEOUT_MS,
  );
});

describe("launcher: auto prefers oam (AUTO_PREFERS_OAM = true, as shipped)", () => {
  // oam 0.21.1 closed the node:crypto gaps (YawLabs/oam#489) that made the
  // default Node-only, so `auto` lands on a usable oam again. Every case runs the
  // UNPATCHED launcher.
  const TIMEOUT_MS = 45_000;

  for (const mode of ["auto", "AUTO", "bogus"]) {
    it(`spawns a usable oam instead of serving on Node (SSH_MCP_RUNTIME=${mode})`, () => {
      // The stub must NOT run: the spawn path was taken. `<node> run <server>`
      // exits non-zero (Node has no script named "run"), which is the signal.
      const r = run(makeLayout(), { mode, oamBin: process.execPath, oamBinAnswers: OAM_AT_FLOOR });
      expect(r.stdout).not.toContain(MARKER);
      expect(r.status).not.toBe(0);
      expect(r.stderr).not.toMatch(/^ssh-mcp: /m);
    });
  }

  // `auto` on a supported oam host serving in-process is the auto row of
  // "launcher: already hosted on oam" above.

  it(
    "falls to a newer oam from a below-floor host with no Node on PATH",
    () => {
      // Node is gone and this oam may not serve, so discovery is all that is
      // left: the posed OAM_BIN is spawned (and, being Node, fails on `run`).
      const r = run(makeLayout(), {
        mode: "auto",
        hostOam: "0.9.0",
        oamBin: process.execPath,
        oamBinAnswers: OAM_AT_FLOOR,
      });
      expect(r.stdout).not.toContain(MARKER);
      expect(r.status).not.toBe(0);
    },
    TIMEOUT_MS,
  );
});

describe("launcher: SSH_MCP_RUNTIME=node always means Node", () => {
  const TIMEOUT_MS = 45_000;

  it(
    "hands off to Node even on a supported oam host",
    () => {
      const layout = makeLayout();
      const r = run(layout, { mode: "node", hostOam: "0.28.0", pathDirs: [nodeDir(layout)], args: ["extra"] });
      expect(r.status, JSON.stringify(r)).toBe(0);
      const payload = stubPayload(r.stdout);
      expect(payload.pid).not.toBe(r.pid);
      expect(payload.oam).toBeNull();
      expect(payload.args).toEqual(["extra"]);
      // Asked for outright, so there is nothing to explain.
      expect(r.stderr).toBe("");
    },
    TIMEOUT_MS,
  );

  it(
    "exits 1 with a Node remedy when there is no Node on PATH",
    () => {
      const r = run(makeLayout(), { mode: "node", hostOam: "0.28.0" });
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stdout).not.toContain(MARKER);
      expect(r.stderr).toMatch(/SSH_MCP_RUNTIME=node on oam 0\.28\.0, and no Node was found on PATH/);
      expect(r.stderr).toMatch(/Put Node on PATH/);
      expect(r.stderr).not.toMatch(/self-update/);
    },
    TIMEOUT_MS,
  );
});

describe("launcher: OAM_INSTALL_DIR discovery", () => {
  // OAM_INSTALL_DIR is the oam installer's install target. The launcher's comment
  // claimed it "can pick either" default location while the code never read it, so
  // an oam installed to a custom directory and left off PATH was never found.
  const exeName = isWin ? "oam.exe" : "oam";

  it("probes the oam in OAM_INSTALL_DIR even when it is not on PATH", () => {
    const layout = makeLayout();
    const installDir = dirWith(layout, exeName, "");
    const r = run(layout, { mode: "oam", oamInstallDir: installDir });
    expect(r.status).toBe(1);
    // The file is empty so it cannot run; being named as a probed candidate is the
    // proof that discovery looked there.
    expect(r.stderr).toContain(`${join(installDir, exeName)} could not be run`);
  });

  it("probes OAM_INSTALL_DIR before PATH", () => {
    const layout = makeLayout();
    const installDir = dirWith(layout, exeName, "");
    const pathDir = dirWith(layout, exeName, "");
    const r = run(layout, { mode: "oam", oamInstallDir: installDir, pathDirs: [pathDir] });
    const installAt = r.stderr.indexOf(join(installDir, exeName));
    const pathAt = r.stderr.indexOf(join(pathDir, exeName));
    expect(installAt, r.stderr).toBeGreaterThanOrEqual(0);
    expect(pathAt, r.stderr).toBeGreaterThan(installAt);
  });
});

describe("launcher: stripPermissionFlags()", () => {
  // oam 0.18.0 appends its --permission / --allow-* flags to every child's NODE_OPTIONS,
  // and Node exits 9 on some of them there ("--allow-net is not allowed in
  // NODE_OPTIONS"). This launcher has no sandbox, so a child gets an env without them.
  const strip = new Function(
    `${extract([/const PERMISSION_FLAG = .*;/, /function stripPermissionFlags\(env\) \{[\s\S]*?\n\}/])}\nreturn stripPermissionFlags;`,
  )() as (env: Record<string, string | undefined>) => Record<string, string | undefined>;

  it("drops --permission and every --allow-* grant, keeping other flags in order", () => {
    const env = {
      NODE_OPTIONS:
        "--max-old-space-size=4096 --permission --allow-fs-read=* --allow-net --no-warnings --allow-child-process",
      OTHER: "x",
    };
    expect(strip(env)).toEqual({ NODE_OPTIONS: "--max-old-space-size=4096 --no-warnings", OTHER: "x" });
  });

  it("removes NODE_OPTIONS entirely when only permission flags were in it", () => {
    const out = strip({ NODE_OPTIONS: "--permission --allow-net=example.com:443", KEEP: "1" });
    expect(out).toEqual({ KEEP: "1" });
    expect("NODE_OPTIONS" in out).toBe(false);
  });

  it("handles a quoted grant value containing spaces", () => {
    expect(strip({ NODE_OPTIONS: '--allow-fs-read="C:\\Program Files\\x" --trace-warnings' })).toEqual({
      NODE_OPTIONS: "--trace-warnings",
    });
  });

  it("drops the older --experimental-permission spelling too", () => {
    expect(strip({ NODE_OPTIONS: "--experimental-permission --enable-source-maps" })).toEqual({
      NODE_OPTIONS: "--enable-source-maps",
    });
  });

  it("returns the same env object when there is nothing to strip", () => {
    const env = { NODE_OPTIONS: "--enable-source-maps" };
    expect(strip(env)).toBe(env);
    const bare = { PATH: "/bin" };
    expect(strip(bare)).toBe(bare);
  });

  it("does not mutate the env it was given", () => {
    const env = { NODE_OPTIONS: "--permission --no-warnings" };
    strip(env);
    expect(env.NODE_OPTIONS).toBe("--permission --no-warnings");
  });

  it("is applied only on an oam host", () => {
    const src = readFileSync(LAUNCHER_SRC, "utf8");
    expect(src).toContain("env: process.versions.oam !== undefined ? stripPermissionFlags(process.env) : process.env,");
  });
});

describe("launcher: Windows PATH discovery", () => {
  it.skipIf(!isWin)("skips a .cmd shim on PATH but names it in oam mode", () => {
    const layout = makeLayout();
    const shimDir = dirWith(layout, "oam.cmd", "@echo off\r\n");
    const r = run(layout, { mode: "oam", pathDirs: [shimDir] });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/oam\.cmd/);
    expect(r.stderr).toMatch(/cannot execute a \.cmd\/\.bat directly/);
  });

  it.skipIf(!isWin)("names the skipped shim in auto mode, then falls back", () => {
    const layout = makeLayout();
    const shimDir = dirWith(layout, "oam.cmd", "@echo off\r\n");
    const r = run(layout, { mode: "auto", pathDirs: [shimDir] });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(MARKER);
    // Silence here is how someone never learns their install is unusable.
    expect(r.stderr).toMatch(/oam\.cmd/);
  });

  it.skipIf(!isWin)("probes an .exe later on PATH and never treats an earlier .cmd shim as a candidate", () => {
    const layout = makeLayout();
    const shimDir = dirWith(layout, "oam.cmd", "@echo off\r\n");
    const exeDir = dirWith(layout, "oam.exe", "");
    const r = run(layout, { mode: "oam", pathDirs: [shimDir, exeDir] });
    expect(r.status).toBe(1);
    // The .exe is empty so it cannot actually run, but the message naming it as
    // a probed candidate proves discovery reached it past the shim that came
    // first. The shim is only ever named as a shape Node cannot execute.
    expect(r.stderr).toContain(`${join(exeDir, "oam.exe")} could not be run`);
    expect(r.stderr).not.toMatch(/oam\.cmd could not be run/);
    expect(r.stderr).toMatch(/oam\.cmd, but Node cannot execute a \.cmd\/\.bat directly/);
  });

  it.skipIf(isWin)("has no shim concept on POSIX -- a bare `oam` is what is looked for", () => {
    const layout = makeLayout();
    const shimDir = dirWith(layout, "oam.cmd", "");
    const r = run(layout, { mode: "oam", pathDirs: [shimDir] });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/no usable oam/);
    expect(r.stderr).not.toMatch(/\.cmd/);
  });
});

describe("launcher: signal handling (POSIX only)", () => {
  // These need REAL signal delivery, which does not exist on Windows: there,
  // process.kill() terminates the target instead of delivering something
  // catchable, and child.kill() is TerminateProcess. That is exactly why the
  // launcher forwards nothing on Windows, so there is no Windows behaviour here
  // to assert -- the absence of coverage matches the absence of a mechanism.
  //
  // Verified out-of-band against node 18 under WSL before these were written:
  //   graceful child -> exit 0,   child caught SIGINT,  no SIGKILL
  //   wedged child   -> exit 130, ~2s after ONE signal (the timer, not a second press)
  const posix = !isWin;

  const OAM_SH = [
    "#!/bin/sh",
    // The launcher probes `--version` first; answer at the floor so the gate
    // passes. Built from OAM_AT_FLOOR, not a literal: the literal this used to
    // carry went stale on a floor bump, so SSH_MCP_RUNTIME=oam exited 1 and both
    // cases failed on POSIX without the child ever starting.
    `case "$1" in --version) echo ${JSON.stringify(OAM_AT_FLOOR.trim())}; exit 0;; esac`,
    "shift", // drop the leading "run"
    'exec node "$OAM_CHILD"',
    "",
  ].join("\n");

  const CHILD_GRACEFUL = [
    'const fs = require("fs");',
    'for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => { fs.writeFileSync(process.env.MARK, s); process.exit(0); });',
    'console.log("CHILD_READY");',
    "setInterval(() => {}, 1000);",
    "",
  ].join("\n");

  const CHILD_WEDGED = [
    'for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => {});',
    'console.log("CHILD_READY");',
    "setInterval(() => {}, 1000);",
    "",
  ].join("\n");

  function signalLayout(childSource: string) {
    const layout = makeLayout();
    const oam = join(layout, "oam");
    writeFileSync(oam, OAM_SH);
    chmodSync(oam, 0o755);
    const child = join(layout, "child.cjs");
    writeFileSync(child, childSource);
    return { layout, oam, child, mark: join(layout, "mark") };
  }

  /** Start the launcher, wait for the child to announce itself, then signal it. */
  function signalOnceAndWait(fixture: ReturnType<typeof signalLayout>, signal: NodeJS.Signals = "SIGINT") {
    return new Promise<{ code: number | null; caught: string }>((resolveRun) => {
      const env: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (typeof v === "string" && !/^(oam_bin|ssh_mcp_runtime|home|mark|oam_child)$/i.test(k)) env[k] = v;
      }
      env.OAM_BIN = fixture.oam;
      env.SSH_MCP_RUNTIME = "oam";
      env.OAM_CHILD = fixture.child;
      env.MARK = fixture.mark;
      env.HOME = join(fixture.layout, "home");

      const proc = spawn(process.execPath, [join(fixture.layout, "bin", "ssh-mcp.mjs")], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let out = "";
      let sent = false;
      proc.stdout.on("data", (d) => {
        out += String(d);
        if (out.includes("CHILD_READY") && !sent) {
          sent = true;
          // One signal only. The escape hatch must not need a second press.
          setTimeout(() => process.kill(proc.pid as number, signal), 50);
        }
      });
      proc.on("exit", (code) => {
        let caught = "";
        try {
          caught = readFileSync(fixture.mark, "utf8");
        } catch {
          // child never handled a signal
        }
        resolveRun({ code, caught });
      });
    });
  }

  // Runs everywhere, so the two POSIX cases below cannot rot unseen on the win32
  // box that runs this suite: the fake oam's banner must clear the real floor.
  it("has a fake oam that answers at or above the launcher's floor", () => {
    const clears = new Function(
      `${extract([
        OAM_MIN_DECL,
        /function parseVersion\(text\) \{[\s\S]*?\n\}/,
        /function oamBanner\(text\) \{[\s\S]*?\n\}/,
        ATLEAST_DECL,
      ])}\nreturn (text) => atLeast(oamBanner(text), OAM_MIN);`,
    )() as (text: string) => boolean;
    const echoed = /echo "([^"]*)"/.exec(OAM_SH)?.[1];
    expect(echoed, "the fake oam no longer echoes a quoted banner").toBeTruthy();
    expect(clears(`${echoed}\n`), `fake oam answers ${JSON.stringify(echoed)}`).toBe(true);
  });

  it.skipIf(!posix)("forwards the signal so the child shuts down gracefully", async () => {
    const r = await signalOnceAndWait(signalLayout(CHILD_GRACEFUL));
    expect(r.caught).toBe("SIGINT");
    // Mirrors the child's clean exit rather than a kill status.
    expect(r.code).toBe(0);
  });

  it.skipIf(!posix)(
    "kills a wedged child after the grace window, on a single signal",
    async () => {
      const r = await signalOnceAndWait(signalLayout(CHILD_WEDGED));
      // 128 + SIGINT(2). Reached without a second press: the timer is the hatch.
      expect(r.code).toBe(130);
      expect(r.caught).toBe("");
    },
    15000,
  );

  // A host that closes the terminal or ends its session SIGHUPs the launcher.
  // Unforwarded, the default action killed the launcher and orphaned the child
  // until stdin EOF (up to EOF_DRAIN_GRACE_MS in src/index.ts). This child
  // records the hangup, then dies OF it, so the launcher must both forward it
  // and mirror the signal death as 128 + SIGHUP(1).
  const CHILD_HUP_DIES = [
    'const fs = require("fs");',
    'process.on("SIGHUP", () => { fs.writeFileSync(process.env.MARK, "SIGHUP"); process.removeAllListeners("SIGHUP"); process.kill(process.pid, "SIGHUP"); });',
    'console.log("CHILD_READY");',
    "setInterval(() => {}, 1000);",
    "",
  ].join("\n");

  it.skipIf(!posix)("forwards SIGHUP and mirrors the child's hangup death as 129", async () => {
    const r = await signalOnceAndWait(signalLayout(CHILD_HUP_DIES), "SIGHUP");
    expect(r.caught).toBe("SIGHUP");
    expect(r.code).toBe(129);
  });

  it.skipIf(!posix)(
    "kills a child wedged on SIGHUP after the grace window, exiting 129",
    async () => {
      const wedged = 'process.on("SIGHUP", () => {}); console.log("CHILD_READY"); setInterval(() => {}, 1000);\n';
      const r = await signalOnceAndWait(signalLayout(wedged), "SIGHUP");
      expect(r.code).toBe(129);
    },
    15000,
  );
});

describe("launcher: signalRelay() -- forwarding, escalation, and signals before 'spawn'", () => {
  // The relay is pure (every effect is injected), so this runs on every
  // platform, including the win32 box where the POSIX cases above are skipped.
  type Relay = {
    onSignal(sig: string): void;
    started(): void;
    failed(): boolean;
    settled(): void;
  };
  type Effects = {
    kills: string[];
    exits: number[];
    timers: Array<{ fn: () => void; ms: number; cleared: boolean }>;
  };
  const NUMBERS: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15, SIGKILL: 9 };

  function load(forward: boolean): { relay: Relay; fx: Effects } {
    const make = new Function(`${extract([/function signalRelay\(\{[\s\S]*?\n\}/])}\nreturn signalRelay;`)() as (
      deps: unknown,
    ) => Relay;
    const fx: Effects = { kills: [], exits: [], timers: [] };
    const relay = make({
      forward,
      kill: (sig: string) => fx.kills.push(sig),
      exit: (code: number) => fx.exits.push(code),
      signalNumber: (sig: string) => NUMBERS[sig],
      setTimer: (fn: () => void, ms: number) => {
        const t = { fn, ms, cleared: false };
        fx.timers.push(t);
        return t;
      },
      clearTimer: (t: { cleared: boolean }) => {
        t.cleared = true;
      },
      escalateAfterMs: 2000,
    });
    return { relay, fx };
  }

  it("forwards SIGINT, SIGTERM and SIGHUP from the shipped forwarded set", () => {
    expect(extract([/const FORWARDED_SIGNALS = \[[^\]]*\];/])).toBe(
      'const FORWARDED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];',
    );
  });

  it("forwards a signal to a started child and escalates to SIGKILL + 128+n on ONE timer", () => {
    const { relay, fx } = load(true);
    relay.started();
    relay.onSignal("SIGHUP");
    relay.onSignal("SIGHUP");
    expect(fx.kills).toEqual(["SIGHUP", "SIGHUP"]);
    expect(fx.timers).toHaveLength(1);
    expect(fx.timers[0].ms).toBe(2000);
    fx.timers[0].fn();
    expect(fx.kills.at(-1)).toBe("SIGKILL");
    expect(fx.exits).toEqual([129]);
  });

  it("holds a signal that arrives before 'spawn' and delivers it once the child starts", () => {
    const { relay, fx } = load(true);
    relay.onSignal("SIGTERM");
    // Nothing is sent to a child that may not exist yet, and nothing exits.
    expect(fx.kills).toEqual([]);
    expect(fx.exits).toEqual([]);
    expect(fx.timers).toHaveLength(0);
    relay.started();
    expect(fx.kills).toEqual(["SIGTERM"]);
    expect(fx.timers).toHaveLength(1);
    fx.timers[0].fn();
    expect(fx.exits).toEqual([143]);
  });

  it("keeps the FIRST pre-spawn signal and delivers it exactly once", () => {
    const { relay, fx } = load(true);
    relay.onSignal("SIGINT");
    relay.onSignal("SIGHUP");
    relay.started();
    expect(fx.kills).toEqual(["SIGINT"]);
    fx.timers[0].fn();
    expect(fx.exits).toEqual([130]);
  });

  it("exits 128+n instead of falling back when the spawn fails with a signal pending", () => {
    const { relay, fx } = load(true);
    relay.onSignal("SIGHUP");
    expect(relay.failed()).toBe(true);
    expect(fx.exits).toEqual([129]);
    expect(fx.kills).toEqual([]);
  });

  it("lets the fallback run when the spawn fails with nothing pending", () => {
    const { relay, fx } = load(true);
    expect(relay.failed()).toBe(false);
    expect(fx.exits).toEqual([]);
  });

  it("clears the escalation once the child is gone", () => {
    const { relay, fx } = load(true);
    relay.started();
    relay.onSignal("SIGINT");
    relay.settled();
    expect(fx.timers[0].cleared).toBe(true);
  });

  it("never forwards when forwarding is off (Windows), but still escalates on the timer", () => {
    const { relay, fx } = load(false);
    relay.onSignal("SIGHUP");
    relay.started();
    expect(fx.kills).toEqual([]);
    expect(fx.timers).toHaveLength(1);
    fx.timers[0].fn();
    expect(fx.kills).toEqual(["SIGKILL"]);
    expect(fx.exits).toEqual([129]);
  });

  it("installs no signal handlers on the in-process path", () => {
    const inProcess = extract([/async function runInProcess\(\) \{[\s\S]*?\n\}/]);
    expect(inProcess).not.toMatch(/process\.on\(/);
  });
});

describe("launcher: launchChild() -- signal handlers span the whole spawn() call", () => {
  // launchChild as shipped, run against a fake spawn/process so the windows a
  // real signal could land in -- INSIDE the synchronous spawn() call (libuv
  // waits there for the child's exec), and between spawn() and 'spawn' -- are
  // driven deterministically on every platform, win32 included.
  type Listener = (...a: unknown[]) => void;
  class FakeChild {
    kills: string[] = [];
    stdin = null;
    private ls = new Map<string, Listener[]>();
    on(ev: string, fn: Listener) {
      this.ls.set(ev, [...(this.ls.get(ev) ?? []), fn]);
      return this;
    }
    emit(ev: string, ...a: unknown[]) {
      for (const fn of this.ls.get(ev) ?? []) fn(...a);
    }
    kill(sig: string) {
      this.kills.push(sig);
      return true;
    }
  }
  type Harness = {
    proc: {
      exits: number[];
      handlers: Map<string, Listener[]>;
      raise(sig: string): void;
    };
    child: FakeChild;
    fallbacks: unknown[];
    run(opts: { signalDuringSpawn?: string; throwFromSpawn?: Error }): Promise<void>;
  };

  function harness(): Harness {
    const handlers = new Map<string, Listener[]>();
    const exits: number[] = [];
    const proc = {
      versions: {},
      env: {},
      exits,
      handlers,
      on(sig: string, fn: Listener) {
        handlers.set(sig, [...(handlers.get(sig) ?? []), fn]);
      },
      off(sig: string, fn: Listener) {
        handlers.set(
          sig,
          (handlers.get(sig) ?? []).filter((h) => h !== fn),
        );
      },
      exit(code: number) {
        exits.push(code);
      },
      raise(sig: string) {
        const hs = handlers.get(sig) ?? [];
        // No listener means Node's default action: the launcher dies.
        if (hs.length === 0) exits.push(-1);
        for (const h of hs) h();
      },
    };
    const child = new FakeChild();
    const fallbacks: unknown[] = [];
    const h: Harness = {
      proc,
      child,
      fallbacks,
      async run({ signalDuringSpawn, throwFromSpawn }) {
        const spawn = () => {
          if (signalDuringSpawn) proc.raise(signalDuringSpawn);
          if (throwFromSpawn) throw throwFromSpawn;
          return child;
        };
        const onLaunchFailed = async (err: unknown) => {
          // Record whether any signal handler was still installed when the
          // fallback took over.
          const live = [...handlers.values()].reduce((n, hs) => n + hs.length, 0);
          fallbacks.push({ err, live });
        };
        const launchChild = new Function(
          "spawn",
          "process",
          "constants",
          "isWin",
          "stripPermissionFlags",
          "fallbackFailed",
          "setTimeout",
          "clearTimeout",
          `${extract([
            /const FORWARDED_SIGNALS = \[[^\]]*\];/,
            /const ESCALATE_AFTER_MS = \d+;/,
            /function signalRelay\(\{[\s\S]*?\n\}/,
            /async function launchChild\(cmd, args, onLaunchFailed\) \{[\s\S]*?\n\}/,
          ])}\nreturn launchChild;`,
        )(
          spawn,
          proc,
          { signals: { SIGHUP: 1, SIGINT: 2, SIGTERM: 15, SIGKILL: 9 } },
          false,
          (e: unknown) => e,
          () => {},
          () => ({}),
          () => {},
        ) as (cmd: string, args: string[], f: (e: unknown) => Promise<void>) => Promise<void>;
        await launchChild("node", [], onLaunchFailed);
      },
    };
    return h;
  }

  it("holds a signal raised INSIDE spawn() and delivers it once 'spawn' fires", async () => {
    const h = harness();
    await h.run({ signalDuringSpawn: "SIGHUP" });
    // Handled, not the default action: the launcher is still alive.
    expect(h.proc.exits).toEqual([]);
    expect(h.child.kills).toEqual([]);
    h.child.emit("spawn");
    expect(h.child.kills).toEqual(["SIGHUP"]);
  });

  it("delivers a signal raised between spawn() returning and 'spawn'", async () => {
    const h = harness();
    await h.run({});
    h.proc.raise("SIGTERM");
    expect(h.proc.exits).toEqual([]);
    h.child.emit("spawn");
    expect(h.child.kills).toEqual(["SIGTERM"]);
  });

  it("exits 128+n, with no fallback, when spawn() throws after a signal was held", async () => {
    const h = harness();
    await h.run({ signalDuringSpawn: "SIGHUP", throwFromSpawn: new Error("EINVAL") });
    expect(h.proc.exits).toEqual([129]);
    expect(h.fallbacks).toEqual([]);
  });

  it("removes every handler before the fallback when spawn() throws with nothing held", async () => {
    const h = harness();
    const err = new Error("EINVAL");
    await h.run({ throwFromSpawn: err });
    expect(h.proc.exits).toEqual([]);
    expect(h.fallbacks).toEqual([{ err, live: 0 }]);
  });

  it("removes every handler before the fallback on an async 'error' with nothing held", async () => {
    const h = harness();
    await h.run({});
    const err = new Error("ENOENT");
    h.child.emit("error", err);
    expect(h.fallbacks).toEqual([{ err, live: 0 }]);
  });

  it("exits 128+n, with no fallback, on an async 'error' after a held signal", async () => {
    const h = harness();
    await h.run({});
    h.proc.raise("SIGINT");
    h.child.emit("error", new Error("ENOENT"));
    expect(h.proc.exits).toEqual([130]);
    expect(h.fallbacks).toEqual([]);
  });
});

describe("launcher: errSync()", () => {
  // It promises a write that a following process.exit cannot truncate, so it has
  // to finish before it returns. It used to be async, starting with
  // `await import("node:fs")`: an un-awaited call before an exit printed nothing.
  it("writes before it returns, without a promise", () => {
    const writes: string[] = [];
    const fakeWriteSync = (_fd: number, buf: Buffer, off: number, len: number) => {
      writes.push(buf.subarray(off, off + len).toString());
      return len;
    };
    const errSync = new Function(
      "writeSync",
      `${extract([/function errSync\(message\) \{[\s\S]*?\n\}/])}\nreturn errSync;`,
    )(fakeWriteSync) as (message: string) => unknown;
    const result = errSync("ssh-mcp: note\n");
    expect(result).toBeUndefined();
    expect(writes.join("")).toBe("ssh-mcp: note\n");
  });

  function loadErrSync(writeSync: (fd: number, buf: Buffer, off: number, len: number) => number) {
    return new Function("writeSync", `${extract([/function errSync\(message\) \{[\s\S]*?\n\}/])}\nreturn errSync;`)(
      writeSync,
    ) as (message: string) => unknown;
  }

  it("resumes after a short write instead of rewriting or dropping bytes", () => {
    const writes: string[] = [];
    const errSync = loadErrSync((_fd, buf, off, len) => {
      const n = Math.min(3, len);
      writes.push(buf.subarray(off, off + n).toString());
      return n;
    });
    errSync("ssh-mcp: a longer diagnostic\n");
    expect(writes.join("")).toBe("ssh-mcp: a longer diagnostic\n");
    expect(writes.length).toBeGreaterThan(1);
  });

  it("retries after EAGAIN until the write goes through", () => {
    const writes: string[] = [];
    let eagains = 0;
    const errSync = loadErrSync((_fd, buf, off, len) => {
      if (eagains < 2) {
        eagains++;
        throw Object.assign(new Error("EAGAIN: resource temporarily unavailable"), { code: "EAGAIN" });
      }
      writes.push(buf.subarray(off, off + len).toString());
      return len;
    });
    errSync("ssh-mcp: note\n");
    expect(eagains).toBe(2);
    expect(writes.join("")).toBe("ssh-mcp: note\n");
  });

  it("gives up quietly on any other write error", () => {
    let calls = 0;
    const errSync = loadErrSync(() => {
      calls++;
      throw Object.assign(new Error("EPIPE: broken pipe"), { code: "EPIPE" });
    });
    expect(() => errSync("ssh-mcp: note\n")).not.toThrow();
    expect(calls, "no retry on a non-EAGAIN error").toBe(1);
  });

  it("is a plain function in the shipped source", () => {
    expect(readFileSync(LAUNCHER_SRC, "utf8")).not.toMatch(/async function errSync/);
  });
});

describe("launcher: source hygiene", () => {
  it("contains no literal control characters", () => {
    // A stray U+0008 shipped from 0.13.0 until it was caught by a commit hook:
    // invisible in a terminal, and it makes git treat the file as binary so the
    // diff cannot be reviewed. Lint, tsc and the tests all passed either way.
    const src = readFileSync(LAUNCHER_SRC, "utf8");
    const offenders: string[] = [];
    src.split("\n").forEach((line, i) => {
      for (const ch of line) {
        const code = ch.codePointAt(0) ?? 0;
        if (code < 32 && ch !== "\t") {
          offenders.push(`line ${i + 1}: U+${code.toString(16).padStart(4, "0").toUpperCase()}`);
        }
      }
    });
    expect(offenders).toEqual([]);
  });
});

describe("launcher: a pre-release of the floor is below the floor", () => {
  // parseVersion truncated "0.28.0-rc.1" to its base, so a release candidate of
  // the floor release cleared OAM_MIN -- though in semver it is OLDER than the
  // release that was verified. It is now below the floor; a pre-release of a
  // LATER release (0.29.0-rc.1) still clears it, its base being newer.
  const load = () =>
    new Function(
      `${extract([
        OAM_MIN_DECL,
        /function parseVersion\(text\) \{[\s\S]*?\n\}/,
        /function oamBanner\(text\) \{[\s\S]*?\n\}/,
        ATLEAST_DECL,
        /function pickNewest\(candidates\) \{[\s\S]*?\n\}/,
      ])}\nreturn { parseVersion, oamBanner, pickNewest };`,
    )() as {
      parseVersion: (t: string) => number[] | null;
      oamBanner: (t: string) => number[] | null;
      pickNewest: PickNewest;
    };

  it("plans discovery, not an in-process serve, on an oam host at the floor's release candidate", () => {
    const runtimePlan = loadRuntimePlan();
    for (const mode of ["auto", "oam"]) {
      expect(runtimePlan({ mode, hostOam: "0.28.0-rc.1" }), mode).toBe("discover");
      expect(runtimePlan({ mode, hostOam: "0.28.1-rc.1" }), mode).toBe("in-process");
      expect(runtimePlan({ mode, hostOam: "0.28.0+build.5" }), `${mode}: build metadata is not a pre-release`).toBe(
        "in-process",
      );
    }
  });

  it("passes over a discovered oam reporting the floor's release candidate", () => {
    const { oamBanner, pickNewest } = load();
    const rc = oamBanner("oam 0.28.0-rc.1\n");
    expect(rc, "still read as a version").toEqual([0, 28, 0]);
    expect(pickNewest([{ path: "rc", version: rc }])).toBeNull();
    const release = oamBanner("oam 0.28.0\n");
    expect(
      pickNewest([
        { path: "rc", version: rc },
        { path: "release", version: release },
      ])?.path,
    ).toBe("release");
    // A later release's pre-release is newer than the floor, and loses only to its own release.
    const next = oamBanner("oam 0.29.0-rc.1\n");
    expect(
      pickNewest([
        { path: "floor", version: release },
        { path: "next-rc", version: next },
      ])?.path,
    ).toBe("next-rc");
    expect(
      pickNewest([
        { path: "next-rc", version: next },
        { path: "next", version: oamBanner("oam 0.29.0\n") },
      ])?.path,
    ).toBe("next");
  });

  it("names the pre-release in the stderr note", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "oam", oamBin: process.execPath, oamBinAnswers: "oam 0.28.0-rc.1\n" });
    expect(r.status, JSON.stringify(r)).toBe(1);
    expect(r.stderr).toMatch(/OAM_BIN=.* is oam 0\.28\.0-rc\.1, older than 0\.28\.0/);
  });
});

describe("launcher: OAM_BIN given as a bare command name", () => {
  // OAM_BIN=oam was existsSync-checked against the cwd only, so an oam that IS on
  // PATH was reported as "does not exist". A name with no directory part is now
  // looked up on PATH, as a shell would (with .exe added on Windows).
  const TIMEOUT_MS = 45_000;
  const fakeName = isWin ? "fakeoam.exe" : "fakeoam";
  /** The launcher's `--version` probe of any `fakeoam*` answers as an oam at the floor. */
  const POSE_FAKEOAM = [
    'import poseCp from "node:child_process";',
    'import { syncBuiltinESMExports as poseSync } from "node:module";',
    'import { basename as poseBase } from "node:path";',
    "const poseReal = poseCp.execFileSync;",
    "poseCp.execFileSync = function (cmd, args, opts) {",
    `  if (poseBase(String(cmd)).startsWith("fakeoam") && args?.[0] === "--version") return ${JSON.stringify(OAM_AT_FLOOR)};`,
    "  return poseReal.call(this, cmd, args, opts);",
    "};",
    "poseSync();",
    "",
  ].join("\n");

  it(
    "resolves the name on PATH and uses that binary",
    () => {
      const layout = makeLayout();
      // Not a real program, so the spawn after the (posed) version probe fails,
      // and the failure message names the path OAM_BIN resolved to.
      const dir = dirWith(layout, fakeName, "not a program\n");
      if (!isWin) chmodSync(join(dir, fakeName), 0o755);
      const r = run(layout, { mode: "auto", oamBin: "fakeoam", pathDirs: [dir], preload: POSE_FAKEOAM });
      expect(r.stderr).not.toMatch(/does not exist/);
      expect(r.stderr).toContain(`failed to launch oam at ${join(dir, fakeName)}`);
      // auto on a Node host: the failed spawn falls back to Node in-process.
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(r.stdout).toContain(MARKER);
    },
    TIMEOUT_MS,
  );

  it("says the name was not found on PATH, rather than that it does not exist", () => {
    const r = run(makeLayout(), { mode: "oam", oamBin: "nosuchoam" });
    expect(r.status, JSON.stringify(r)).toBe(1);
    expect(r.stderr).toMatch(/OAM_BIN=nosuchoam was not found on PATH/);
    expect(r.stderr).toMatch(/Point OAM_BIN at an existing oam binary/);
  });
});

describe("launcher: piped mode drains stdout before exiting", () => {
  // On an oam host the child's stdout is piped through this process. The exit
  // used to follow the child's 'close' at once, while the copied bytes could
  // still sit in process.stdout's write queue -- and process.exit drops them.
  // The preload makes every stdout write in the LAUNCHER complete 300 ms late,
  // which is what a slow pipe reader looks like; the child (a Node handoff)
  // gets no preload.
  const SLOW_STDOUT = [
    "const slowWrite = process.stdout._write;",
    "process.stdout._write = function (chunk, enc, cb) { setTimeout(() => slowWrite.call(this, chunk, enc, cb), 300); };",
    "const slowWritev = process.stdout._writev;",
    "if (slowWritev) process.stdout._writev = function (chunks, cb) { setTimeout(() => slowWritev.call(this, chunks, cb), 300); };",
    "",
  ].join("\n");

  it("delivers the child's last stdout bytes after the child has exited", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "node", hostOam: "0.28.0", pathDirs: [nodeDir(layout)], preload: SLOW_STDOUT });
    expect(r.status, JSON.stringify(r)).toBe(0);
    const payload = stubPayload(r.stdout);
    expect(payload.pid, "served by a Node child").not.toBe(r.pid);
  }, 45_000);

  // A host that has already closed its end of the pipe makes every write to the
  // launcher's stdout fail (EPIPE). With no 'error' listener on process.stdout
  // that error was an uncaught exception, and the launcher exited 1 instead of
  // with the child's status.
  const BROKEN_STDOUT = [
    "process.stdout._write = function (chunk, enc, cb) { setImmediate(() => cb(Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }))); };",
    "process.stdout._writev = undefined;",
    "",
  ].join("\n");

  it("exits with the child's status when the host has closed stdout (EPIPE)", () => {
    const layout = makeLayout();
    const r = run(layout, { mode: "node", hostOam: "0.28.0", pathDirs: [nodeDir(layout)], preload: BROKEN_STDOUT });
    expect(r.stderr, "no uncaught EPIPE").not.toMatch(/EPIPE/);
    expect(r.status, JSON.stringify(r)).toBe(0);
  }, 45_000);
});
