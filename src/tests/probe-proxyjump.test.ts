import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// The diagnostic probe must not write known_hosts through a ProxyJump hop.
//
// OpenSSH turns ProxyJump into `ssh [-l user] [-p port] [-F config] [-v] [-J rest]
// -W '[%h]:%p' hop`: the outer command's -o options are NOT carried to the hop, only
// a command-line -F is (measured on OpenSSH_10.6p2: "Executing proxy command: exec
// ssh -l hopuser -p 1 -F <cfg> -v -W '[127.0.0.2]:1' 127.0.0.1"). So the hop ran
// with the operator's own config, and a `StrictHostKeyChecking accept-new` there
// pinned the bastion's key into ~/.ssh/known_hosts. The probe now hands ssh a
// generated -F file whose leading options (first value wins) apply to every host.
// ---------------------------------------------------------------------------

let calls: { cmd: string; args: string[] }[] = [];
let onExec: (cmd: string, args: string[]) => string = () => "SSH_OK";

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: unknown) => {
      // The live test below needs the real client; everything else is faked.
      if (useRealExec) return actual.execFileSync(cmd, args, opts as never);
      calls.push({ cmd, args });
      return onExec(cmd, args);
    },
  });
});
let useRealExec = false;

// rmSync can be made to throw (Windows AV holding the file: EBUSY / EPERM), to show
// that a failed cleanup never replaces the probe's result.
const rmState = vi.hoisted(() => ({ fail: null as Error | null, calls: [] as unknown[][] }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    rmSync: (...args: unknown[]) => {
      rmState.calls.push(args);
      if (rmState.fail) throw rmState.fail;
      return (actual.rmSync as (...a: unknown[]) => unknown)(...args);
    },
  };
});

import {
  checkConnectivity,
  PROBE_PIN_FILES,
  PROBE_USER_KNOWN_HOSTS,
  probeConfigDirCandidates,
  probeConfigIncludes,
  probeConfigText,
  probeOptions,
  probeSshArgs,
  probeSshConnection,
  windowsSshIsPosixBuild,
  withProbeConfigFile,
} from "../diagnose.js";

beforeEach(() => {
  calls = [];
  onExec = () => "SSH_OK";
  useRealExec = false;
  rmState.fail = null;
  rmState.calls = [];
});
afterEach(() => vi.unstubAllEnvs());

const OPTION_LINES = [
  "ConnectTimeout 5",
  "BatchMode yes",
  "StrictHostKeyChecking accept-new",
  `UserKnownHostsFile ${PROBE_USER_KNOWN_HOSTS}`,
  "GlobalKnownHostsFile /dev/null",
  "UpdateHostKeys no",
  // Multiplexing and the host-key sources ssh_exec never reads are off too (probeOptions).
  "ControlMaster no",
  "ControlPath none",
  "ControlPersist no",
  "VerifyHostKeyDNS no",
];

describe("probeConfigText", () => {
  it("starts with the probe's options, before any Host line, then the Includes", () => {
    const text = probeConfigText(["~/.ssh/config", "/etc/ssh/ssh_config"], undefined, false);
    expect(text.split("\n").filter(Boolean)).toEqual([
      ...OPTION_LINES,
      "Include ~/.ssh/config",
      "Include /etc/ssh/ssh_config",
    ]);
  });

  it("adds KnownHostsCommand none only when asked, after the fixed options", () => {
    expect(probeConfigText([], undefined, false)).not.toContain("KnownHostsCommand");
    const lines = probeConfigText([], undefined, false, [], true).split("\n").filter(Boolean);
    expect(lines).toEqual([...OPTION_LINES, "KnownHostsCommand none"]);
  });

  it("uses StrictHostKeyChecking yes in strict mode", () => {
    expect(probeConfigText([], undefined, true)).toMatch(/^StrictHostKeyChecking yes$/m);
  });

  it("quotes an Include path with spaces and drops one it cannot quote", () => {
    const text = probeConfigText(["C:/Program Files/ssh/ssh_config", 'bad"path'], undefined, false);
    expect(text).toContain('Include "C:/Program Files/ssh/ssh_config"');
    expect(text).not.toContain("bad");
  });
});

describe("probeConfigIncludes", () => {
  it("reads the user's config through ssh's own `~` and the system file on POSIX", () => {
    expect(probeConfigIncludes("linux", {})).toEqual(["~/.ssh/config", "/etc/ssh/ssh_config"]);
  });

  it("uses %PROGRAMDATA% with forward slashes for Windows' own OpenSSH", () => {
    expect(probeConfigIncludes("win32", { PROGRAMDATA: "D:\\ProgramData" }, false)).toEqual([
      "~/.ssh/config",
      "D:/ProgramData/ssh/ssh_config",
    ]);
  });

  it("uses /etc/ssh/ssh_config for an MSYS/Cygwin ssh on Windows", () => {
    expect(probeConfigIncludes("win32", { PROGRAMDATA: "C:\\ProgramData" }, true)).toEqual([
      "~/.ssh/config",
      "/etc/ssh/ssh_config",
    ]);
  });
});

describe("probeSshArgs / probeSshConnection carry the -F file", () => {
  it("puts -F <file> before `--`, keeping the outer -o flags", () => {
    const args = probeSshArgs("box.test", undefined, undefined, false, "C:/tmp/x/ssh_config");
    expect(args[args.indexOf("-F") + 1]).toBe("C:/tmp/x/ssh_config");
    expect(args.indexOf("-F")).toBeLessThan(args.indexOf("--"));
    expect(args).toContain("UpdateHostKeys=no");
  });

  it("writes the file before the run, passes it with -F, and removes it afterwards", async () => {
    let seen: { path: string; text: string } | null = null;
    onExec = (_cmd, args) => {
      const path = args[args.indexOf("-F") + 1];
      seen = { path, text: readFileSync(path, "utf8") };
      return "SSH_OK";
    };
    expect((await probeSshConnection("box.test")).outcome).toBe("ok");
    expect(seen).not.toBeNull();
    const { path, text } = seen as unknown as { path: string; text: string };
    expect(path).not.toMatch(/\\/); // a backslash would be eaten by the hop's `sh -c`
    expect(text.split("\n").slice(0, OPTION_LINES.length)).toEqual(OPTION_LINES);
    expect(text).toMatch(/^Include ~\/\.ssh\/config$/m);
    expect(existsSync(path)).toBe(false);
  });

  it("removes the file when the callback throws", () => {
    let path = "";
    expect(() =>
      withProbeConfigFile("ConnectTimeout 5\n", (p) => {
        path = p ?? "";
        throw new Error("boom");
      }),
    ).toThrow("boom");
    expect(path).not.toBe("");
    expect(existsSync(path)).toBe(false);
  });

  it("falls back to no -F when no candidate dir is safe in the hop's shell command", () => {
    // OpenSSH splices the -F path into the hop command unquoted.
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp test "));
    try {
      let got: string | undefined = "unset";
      withProbeConfigFile(
        "x\n",
        (p) => {
          got = p;
        },
        [dir],
      );
      expect(got).toBeUndefined();
      // Nothing was created in the unsafe dir only to be thrown away.
      expect(readdirSync(dir)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// When os.tmpdir() is not shell-safe -- common on Windows: an 8.3 name such as
// C:/Users/JOHNSM~1/AppData/Local/Temp, or a user name with a space -- the probe
// must not silently drop -F and leave the ProxyJump hop under the operator's config.
// ---------------------------------------------------------------------------
describe("probe config dir fallbacks", () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "ssh-mcp-fb-"));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("accepts a `~` inside the path (8.3 short names): sh does not expand it mid-word, cmd never does", () => {
    const short = join(root, "JOHNSM~1");
    mkdirSync(short);
    let got: string | undefined;
    withProbeConfigFile("x\n", (p) => (got = p), [short]);
    expect(got).toMatch(/JOHNSM~1\/ssh-mcp-probe-[^/]+\/ssh_config$/);
  });

  it("uses the next candidate when the first is not shell-safe", () => {
    const unsafe = join(root, "has space");
    const safe = join(root, "safe");
    mkdirSync(unsafe);
    mkdirSync(safe);
    let got: string | undefined;
    withProbeConfigFile("x\n", (p) => (got = p), [unsafe, safe]);
    expect(got?.startsWith(safe.replaceAll("\\", "/"))).toBe(true);
  });

  it("lists tmpdir, then its resolved long path, then ~/.ssh", () => {
    // A link with a space in its name standing in for an 8.3 / aliased temp dir:
    // realpathSync.native resolves it to the target (on Windows, the long name).
    const target = join(root, "long-target");
    const link = join(root, "link with space");
    mkdirSync(target);
    symlinkSync(target, link, "junction");
    const home = join(root, "home");
    const cands = probeConfigDirCandidates(link, home);
    expect(cands[0]).toBe(link);
    expect(cands[1].toLowerCase()).toBe(realpathSync.native(target).toLowerCase());
    expect(cands[2]).toBe(join(home, ".ssh"));

    let got: string | undefined;
    withProbeConfigFile("x\n", (p) => (got = p), cands);
    expect(got?.toLowerCase().startsWith(realpathSync.native(target).replaceAll("\\", "/").toLowerCase())).toBe(true);
  });

  it("falls back to a private dir under ~/.ssh when no temp spelling is safe", () => {
    const home = join(root, "home");
    mkdirSync(join(home, ".ssh"), { recursive: true });
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    let got: string | undefined;
    let inside: string[] = [];
    withProbeConfigFile(
      "x\n",
      (p) => {
        got = p;
        inside = readdirSync(join(home, ".ssh"));
      },
      probeConfigDirCandidates(unsafe, home),
    );
    expect(got?.startsWith(join(home, ".ssh").replaceAll("\\", "/"))).toBe(true);
    expect(inside.some((n) => n.startsWith("ssh-mcp-probe-"))).toBe(true);
    // And it is gone afterwards: ~/.ssh is the operator's directory.
    expect(readdirSync(join(home, ".ssh"))).toEqual([]);
  });

  it("says the hop could not be isolated when no -F was possible and the host has a ProxyJump", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "hostname 10.0.0.5\nproxyjump admin@bastion\n" : "SSH_OK");
    const r = await probeSshConnection("box.test", undefined, [unsafe]);
    expect(r.outcome).toBe("ok");
    expect(r.note).toMatch(/ProxyJump hop \(admin@bastion\) could not be isolated/);
    // The probe ran without -F.
    expect(calls.find((c) => c.args[0] !== "-G")?.args).not.toContain("-F");
  });

  it("adds no note for a host without ProxyJump, nor when -F was made", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "hostname 10.0.0.5\nproxyjump none\n" : "SSH_OK");
    expect((await probeSshConnection("box.test", undefined, [unsafe])).note).toBeUndefined();

    calls = [];
    onExec = (_cmd, args) => (args[0] === "-G" ? "proxyjump admin@bastion\n" : "SSH_OK");
    expect((await probeSshConnection("box.test", undefined, [root])).note).toBeUndefined();
    // With -F in hand, no `ssh -G` is spent asking.
    expect(calls.some((c) => c.args[0] === "-G")).toBe(false);
  });

  it("checkConnectivity surfaces the isolation note in its message", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    vi.stubEnv("TMPDIR", unsafe);
    vi.stubEnv("TMP", unsafe);
    vi.stubEnv("TEMP", unsafe);
    // No ~/.ssh under this home, so the last fallback fails too.
    vi.stubEnv("HOME", unsafe);
    vi.stubEnv("USERPROFILE", unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "proxyjump admin@bastion\n" : "SSH_OK");
    const r = await checkConnectivity("box.test");
    expect(r.message).toMatch(/^SSH connection to box\.test:22 succeeded\. Note: .*could not be isolated/);
  });
});

describe("probe config cleanup", () => {
  it("retries the removal and never lets a cleanup failure replace the probe's result", () => {
    rmState.fail = Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
    let path = "";
    const result = withProbeConfigFile("x\n", (p) => {
      path = p ?? "";
      return "probe-result";
    });
    expect(result).toBe("probe-result");
    const opts = rmState.calls[0]?.[1] as { maxRetries?: number } | undefined;
    expect(opts?.maxRetries).toBeGreaterThan(0);
    rmState.fail = null;
    rmSync(dirname(path), { recursive: true, force: true });
  });

  it("still rethrows the callback's own error when cleanup also fails", () => {
    rmState.fail = Object.assign(new Error("EPERM"), { code: "EPERM" });
    let path = "";
    expect(() =>
      withProbeConfigFile("x\n", (p) => {
        path = p ?? "";
        throw new Error("boom");
      }),
    ).toThrow("boom");
    rmState.fail = null;
    rmSync(dirname(path), { recursive: true, force: true });
  });
});

// ---------------------------------------------------------------------------
// Live: the real client resolves the generated file for a ProxyJump target AND its
// hop. Hermetic: `ssh -G` connects nowhere, and the Include points at a temp user
// config rather than ~/.ssh/config.
// ---------------------------------------------------------------------------
const hasSsh = spawnSync("ssh", ["-V"], { stdio: "ignore", windowsHide: true }).status === 0;

describe.skipIf(!hasSsh)("the generated -F file against a real ssh -G", () => {
  it("overrides the user's accept-new / UpdateHostKeys for the target and the hop", (ctx) => {
    useRealExec = true;
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-pj-"));
    try {
      const userCfg = join(dir, "user_config");
      writeFileSync(
        userCfg,
        "StrictHostKeyChecking accept-new\nHost target\n  HostName 127.0.0.2\n  Port 1\n  ProxyJump hopuser@127.0.0.1:1\nHost *\n  UpdateHostKeys yes\n",
        { mode: 0o600 },
      );
      // Spell the path the way this ssh build reads it: MSYS treats `C:/...` as relative.
      let include = userCfg.replace(/\\/g, "/");
      if (process.platform === "win32" && windowsSshIsPosixBuild()) {
        include = include.replace(/^([A-Za-z]):/, (_, d: string) => `/${d.toLowerCase()}`);
      }
      withProbeConfigFile(probeConfigText([include], undefined, true), (cfg) => {
        if (!cfg) return ctx.skip();
        const run = (h: string) => {
          try {
            return execFileSync("ssh", ["-G", "-F", cfg, h], { encoding: "utf8", windowsHide: true });
          } catch (e) {
            const msg = String((e as { stderr?: unknown }).stderr ?? e);
            // Windows' OpenSSH refuses an Include'd file whose ACL it dislikes.
            if (/Bad owner or permissions/.test(msg)) ctx.skip();
            throw e;
          }
        };
        const target = run("target");
        expect(target).toMatch(/^proxyjump hopuser@\[?127\.0\.0\.1\]?:1$/m);
        for (const out of [target, run("127.0.0.1")]) {
          expect(out).toMatch(/^userknownhostsfile \/dev\/null /m);
          expect(out).toMatch(/^globalknownhostsfile \/dev\/null$/m);
          expect(out).toMatch(/^updatehostkeys (no|false)$/m);
          expect(out).toMatch(/^stricthostkeychecking (yes|true)$/m);
          expect(out).toMatch(/^batchmode yes$/m);
        }
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// One source for every probe option value: the argv's `-o Key=Value` flags, the -F
// file's `Key Value` lines and the exported PROBE_USER_KNOWN_HOSTS that CLAUDE.md
// names must all be renderings of probeOptions, so none can drift from the others.
describe("probe options have a single source", () => {
  for (const strict of [false, true]) {
    it(`argv and -F text are both rendered from probeOptions (strict=${strict})`, () => {
      const opts = probeOptions(PROBE_PIN_FILES, strict);
      const args = probeSshArgs("box.test", undefined, PROBE_PIN_FILES, strict);
      const flags: string[] = [];
      for (let i = 0; i < args.length; i++) if (args[i] === "-o") flags.push(args[i + 1]);
      expect(flags).toEqual(opts.map(([k, v]) => `${k}=${v}`));
      const lines = probeConfigText([], PROBE_PIN_FILES, strict).split("\n").filter(Boolean);
      expect(lines).toEqual(opts.map(([k, v]) => `${k} ${v}`));
    });
  }

  it("the default UserKnownHostsFile value IS the exported PROBE_USER_KNOWN_HOSTS", () => {
    const value = new Map(probeOptions(PROBE_PIN_FILES, false)).get("UserKnownHostsFile");
    expect(value).toBe(PROBE_USER_KNOWN_HOSTS);
    expect(PROBE_USER_KNOWN_HOSTS).toBe(["/dev/null", ...PROBE_PIN_FILES].join(" "));
  });
});
