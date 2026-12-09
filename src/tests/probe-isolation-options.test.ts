import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// The probe must not inherit the operator's connection multiplexing or extra host-key
// sources, and its unisolated-hop caveat must see the hop ssh actually takes.
//
// OpenSSH's ssh.c tries muxclient() on a live ControlPath BEFORE ssh_connect, so with
// `ControlMaster auto` / `ControlPath ~/.ssh/cm-%C` / `ControlPersist 10m` in
// ~/.ssh/config (which the -F file Includes) the probe's `echo SSH_OK` ran through an
// existing master: no key exchange, no host-key check, no auth -- "succeeded" while
// every ssh_exec (ssh2 never multiplexes) failed. With no master yet it SPAWNED a
// backgrounded one that outlived the probe. VerifyHostKeyDNS and KnownHostsCommand are
// host-key sources ssh_exec's verifier never consults. Measured on OpenSSH_10.6p2
// (MSYS) and OpenSSH_for_Windows_9.5p2: both accept every one of these keywords with
// -o, and the -F file's leading lines beat the Included `Host *` block.
// ---------------------------------------------------------------------------

let calls: { cmd: string; args: string[] }[] = [];
let onExec: (cmd: string, args: string[]) => string = () => "SSH_OK";
/** The -F file's text as the probe's ssh saw it (read while the file exists). */
let configTexts: string[] = [];
let useRealExec = false;

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: unknown) => {
      if (useRealExec) return actual.execFileSync(cmd, args, opts as never);
      calls.push({ cmd, args });
      const f = args.indexOf("-F");
      if (cmd === "ssh" && args[0] !== "-G" && f !== -1) configTexts.push(readFileSync(args[f + 1], "utf8"));
      return onExec(cmd, args);
    },
  });
});

const {
  knownHostsFilesFromSshG,
  PROBE_PIN_FILES,
  probeConfigText,
  probeKnownHostsFiles,
  probeOptions,
  probeSshConnection,
  runIsolatedSsh,
  windowsSshIsPosixBuild,
  withProbeConfigFile,
} = await import("../diagnose.js");

let root = "";
beforeEach(() => {
  calls = [];
  configTexts = [];
  onExec = () => "SSH_OK";
  useRealExec = false;
  root = mkdtempSync(join(tmpdir(), "ssh-mcp-iso-"));
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

const MUX_OFF: Array<[string, string]> = [
  ["ControlMaster", "no"],
  ["ControlPath", "none"],
  ["ControlPersist", "no"],
  ["VerifyHostKeyDNS", "no"],
];

describe("probeOptions turns off multiplexing and the host-key sources ssh_exec never reads", () => {
  for (const strict of [false, true]) {
    it(`ControlMaster / ControlPath / ControlPersist / VerifyHostKeyDNS (strict=${strict})`, () => {
      const opts = probeOptions(PROBE_PIN_FILES, strict);
      for (const pair of MUX_OFF) expect(opts).toContainEqual(pair);
      const text = probeConfigText([], PROBE_PIN_FILES, strict);
      for (const [k, v] of MUX_OFF) expect(text).toMatch(new RegExp(`^${k} ${v}$`, "m"));
    });
  }

  // An ssh older than 8.5 refuses the keyword outright ("Bad configuration option"), which
  // would break every probe; ssh -G names a KnownHostsCommand only when one is set, which
  // also proves this ssh knows the keyword.
  it("KnownHostsCommand none only when the target's ssh -G named one", () => {
    expect(probeOptions(PROBE_PIN_FILES, false).map(([k]) => k)).not.toContain("KnownHostsCommand");
    expect(probeOptions(PROBE_PIN_FILES, false, [], true)).toContainEqual(["KnownHostsCommand", "none"]);
  });

  it("knownHostsFilesFromSshG carries ssh -G's knownhostscommand through to the probe", () => {
    const files = knownHostsFilesFromSshG({ knownhostscommand: "/usr/bin/kh %H" }, "linux", "/home/u");
    expect(files.command).toBe("/usr/bin/kh %H");
    expect(probeKnownHostsFiles(files, "linux", "/home/u")?.disableCommand).toBe(true);
    const plain = knownHostsFilesFromSshG({}, "linux", "/home/u");
    expect(plain.command).toBeUndefined();
    expect(probeKnownHostsFiles(plain, "linux", "/home/u")?.disableCommand).toBeUndefined();
  });

  it("the probe's argv and its -F file both carry them", async () => {
    const files = knownHostsFilesFromSshG({ knownhostscommand: "/usr/bin/kh %H" });
    await probeSshConnection("box.test", undefined, [root], files);
    const probe = calls.find((c) => c.cmd === "ssh" && c.args[0] !== "-G");
    const flags = probe?.args.filter((_, i, a) => a[i - 1] === "-o") ?? [];
    for (const [k, v] of [...MUX_OFF, ["KnownHostsCommand", "none"]]) {
      expect(flags).toContain(`${k}=${v}`);
      expect(configTexts[0]).toMatch(new RegExp(`^${k} ${v}$`, "m"));
    }
  });
});

describe("unisolatedHopNote sees the hop the probe actually takes", () => {
  it("asks ssh -G with the probe's login and port, so a `Match user` ProxyJump is seen", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    // ProxyJump only for user git on port 2222, as a `Match user git` block would resolve.
    onExec = (_cmd, args) => {
      if (args[0] !== "-G") return "SSH_OK";
      const l = args.indexOf("-l");
      const p = args.indexOf("-p");
      return l !== -1 && args[l + 1] === "git" && p !== -1 && args[p + 1] === "2222"
        ? "hostname gh.test\nproxyjump bastion\n"
        : "hostname gh.test\n";
    };
    const r = await runIsolatedSsh("gh", () => ["--", "git@gh"], [unsafe], undefined, { user: "git", port: 2222 });
    expect(r.note).toMatch(/ProxyJump hop \(bastion\) could not be isolated/);
  });

  it("a ProxyCommand route is just as unisolated and gets a note too", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "hostname 10.0.0.5\nproxycommand ssh -W %h:%p bastion\n" : "SSH_OK");
    const r = await probeSshConnection("box.test", undefined, [unsafe]);
    expect(r.note).toMatch(/ProxyCommand \(ssh -W %h:%p bastion\)/);
    expect(r.note).toMatch(/could not be isolated/);
  });

  it("no note for a direct host", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "hostname 10.0.0.5\nproxyjump none\nproxycommand none\n" : "SSH_OK");
    expect((await probeSshConnection("box.test", undefined, [unsafe])).note).toBeUndefined();
  });

  it("probeSshConnection passes its explicit port to that lookup", async () => {
    const unsafe = join(root, "has space");
    mkdirSync(unsafe);
    onExec = (_cmd, args) => (args[0] === "-G" ? "hostname 10.0.0.5\n" : "SSH_OK");
    await probeSshConnection("box.test", 2200, [unsafe]);
    const g = calls.find((c) => c.args[0] === "-G");
    expect(g?.args).toEqual(["-G", "-p", "2200", "--", "box.test"]);
  });
});

// Live: the real client resolves the generated -F file over an Included `Host *` that
// turns multiplexing on. Hermetic: `ssh -G` connects nowhere.
const hasSsh = spawnSync("ssh", ["-V"], { stdio: "ignore", windowsHide: true }).status === 0;

describe.skipIf(!hasSsh)("the generated -F file against a real ssh -G", () => {
  it("beats the operator's ControlMaster / ControlPath / ControlPersist / VerifyHostKeyDNS", (ctx) => {
    useRealExec = true;
    const userCfg = join(root, "user_config");
    writeFileSync(
      userCfg,
      "Host *\n  ControlMaster auto\n  ControlPath ~/.ssh/cm-%C\n  ControlPersist 10m\n  VerifyHostKeyDNS yes\n",
      { mode: 0o600 },
    );
    let include = userCfg.replace(/\\/g, "/");
    if (process.platform === "win32" && windowsSshIsPosixBuild()) {
      include = include.replace(/^([A-Za-z]):/, (_, d: string) => `/${d.toLowerCase()}`);
    }
    withProbeConfigFile(probeConfigText([include], undefined, false), (cfg) => {
      if (!cfg) return ctx.skip();
      let out: string;
      try {
        out = execFileSync("ssh", ["-G", "-F", cfg, "prod.test"], { encoding: "utf8", windowsHide: true });
      } catch (e) {
        if (/Bad owner or permissions/.test(String((e as { stderr?: unknown }).stderr ?? e))) return ctx.skip();
        throw e;
      }
      expect(out).toMatch(/^controlmaster (no|false)$/m);
      // `ControlPath none` clears it: ssh -G prints no line at all.
      expect(out).not.toMatch(/^controlpath /m);
      expect(out).toMatch(/^controlpersist no$/m);
      expect(out).toMatch(/^verifyhostkeydns (no|false)$/m);
    });
  });
});
