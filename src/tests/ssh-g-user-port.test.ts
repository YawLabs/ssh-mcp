import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// `ssh -G` must resolve with the caller's username and port.
//
// ssh evaluates `Match user X` against the login it was given with -l, and expands
// %r / %p in IdentityAgent with the -l / -p values (measured, OpenSSH_10.6p2:
// `ssh -G -l deploy foo` under `Match user deploy` prints that block's IdentityFile and
// ProxyJump; `ssh -G -l carol -p 2299 foo` prints identityagent .../agent-2299-carol.sock).
// Without -l / -p, a call as `deploy` got the CONFIG user's view -- another user's
// IdentityFile, ProxyJump and ProxyCommand -- and the cache keyed on the host alone then
// handed that one answer to every user.
// ---------------------------------------------------------------------------

const stubs = vi.hoisted(() => ({
  home: "",
  /** "fake": answer from the argv below; "live": the real ssh, with `-F <config>` added. */
  mode: "fake" as "fake" | "live",
  configFile: "",
  calls: [] as string[][],
}));

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, homedir: () => stubs.home };
});

/**
 * What OpenSSH prints for the fixture config below, computed from the argv the way ssh
 * evaluates it: the -l user selects the `Match user deploy` block, and %p / %r in
 * IdentityAgent take the -p / -l values, else the config's Port / User.
 */
function fakeSshG(args: string[]): { stdout: string; ok: boolean } {
  const dashdash = args.indexOf("--");
  if (dashdash === -1 || dashdash !== args.length - 2) return { stdout: "malformed argv", ok: false };
  const host = args[args.length - 1];
  if (host !== "foo") return { stdout: "", ok: false };
  const opt = (flag: string) => {
    const i = args.indexOf(flag);
    return i !== -1 && i < dashdash ? args[i + 1] : undefined;
  };
  const user = opt("-l") ?? "alice";
  const port = opt("-p") ?? "2200";
  const lines = [
    `user ${user}`,
    "hostname 127.0.0.1",
    `port ${port}`,
    `identityagent /agents/agent-${port}-${user}.sock`,
  ];
  if (user === "deploy") lines.push("identityfile ~/deploy_key", "proxyjump deploy-bastion");
  else lines.push("identityfile ~/.ssh/id_ed25519");
  return { stdout: lines.join("\n"), ok: true };
}

// Mocked at the spawn boundary, not at diagnose.js's runArgs export: configLookup calls
// runArgs inside its own module, where a module mock does not reach. Every other
// command (ssh -V, ssh-keygen below) calls through.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const execFileSync = ((cmd: string, args: string[], options?: Record<string, unknown>) => {
    if (cmd === "ssh" && args?.[0] === "-G") {
      stubs.calls.push([...args]);
      if (stubs.mode === "live") return actual.execFileSync(cmd, ["-F", stubs.configFile, ...args], options);
      const { stdout, ok } = fakeSshG(args);
      if (!ok)
        throw Object.assign(new Error("ssh -G failed"), { stdout: Buffer.from(stdout), stderr: Buffer.from("") });
      return stdout;
    }
    return actual.execFileSync(cmd, args, options);
  }) as typeof actual.execFileSync;
  const { execFileFromSync } = await import("./helpers/exec-file-from-sync.js");
  return { ...actual, execFileSync, execFile: execFileFromSync(execFileSync as never) };
});

const ROOT = mkdtempSync(join(tmpdir(), "ssh-mcp-g-user-"));
const HOME = join(ROOT, "home");
mkdirSync(join(HOME, ".ssh"), { recursive: true });
stubs.home = HOME;

const hasSsh = spawnSync("ssh", ["-V"], { stdio: "ignore", windowsHide: true }).status === 0;
const hasKeygen = spawnSync("ssh-keygen", ["--help"], { stdio: "ignore", windowsHide: true }).error === undefined;

const deployKey = join(HOME, "deploy_key");
if (hasKeygen) {
  const src = join(ROOT, "k");
  execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "", "-C", "", "-f", src, "-q"], { stdio: "ignore" });
  copyFileSync(src, deployKey);
}

afterAll(() => rmSync(ROOT, { recursive: true, force: true }));

const { clearSshConfigCache, connectWithProxy, isInvalidHostError, resolveConfig } = await import("../ssh.js");
const { configLookup, resolveScanTarget } = await import("../diagnose.js");

const realAuthSock = process.env.SSH_AUTH_SOCK;
const realPlatform = Object.getOwnPropertyDescriptor(process, "platform");
beforeEach(() => {
  clearSshConfigCache();
  stubs.calls = [];
  stubs.mode = "fake";
  // No agent: the key walk then loads whatever it finds, so keyFile is a direct readout.
  // SSH_AUTH_SOCK="" alone is not "no agent" on Windows -- resolveAgentSocket treats ""
  // as unset and offers the OpenSSH named pipe, which turns on the unparsable-key skip --
  // so the platform is pinned to linux as well (as ssh-auth.test.ts does).
  process.env.SSH_AUTH_SOCK = "";
  Object.defineProperty(process, "platform", { value: "linux", configurable: true });
});
afterEach(() => {
  if (realPlatform) Object.defineProperty(process, "platform", realPlatform);
  if (realAuthSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = realAuthSock;
});

describe("resolveConfig: ssh -G carries the caller's -l / -p", () => {
  it("with neither, the argv is unchanged: -G -- host", () => {
    resolveConfig({ host: "foo", password: "x" });
    expect(stubs.calls).toEqual([["-G", "--", "foo"]]);
  });

  it("a caller username is passed as -l, before the `--`", () => {
    resolveConfig({ host: "foo", username: "deploy", password: "x" });
    expect(stubs.calls).toEqual([["-G", "-l", "deploy", "--", "foo"]]);
  });

  it("a caller port is passed as -p, before the `--`", () => {
    resolveConfig({ host: "foo", port: 2299, password: "x" });
    expect(stubs.calls).toEqual([["-G", "-p", "2299", "--", "foo"]]);
  });

  it.runIf(hasKeygen)("`Match user deploy` applies to deploy and not to alice", () => {
    const deploy = resolveConfig({ host: "foo", username: "deploy" });
    expect(deploy.proxyJump).toBe("deploy-bastion");
    expect(deploy.auth?.keyFile).toBe(deployKey);

    const alice = resolveConfig({ host: "foo", username: "alice" });
    expect(alice.proxyJump).toBeUndefined();
    expect(alice.auth?.keyFile).toBeUndefined();
  });

  it("the cache keys on host + user + port: no answer is shared across them, and repeats hit it", () => {
    for (let round = 0; round < 2; round++) {
      expect(resolveConfig({ host: "foo", username: "deploy", password: "x" }).proxyJump).toBe("deploy-bastion");
      expect(resolveConfig({ host: "foo", username: "alice", password: "x" }).proxyJump).toBeUndefined();
      expect(resolveConfig({ host: "foo", password: "x" }).proxyJump).toBeUndefined();
      expect(resolveConfig({ host: "foo", port: 2299, password: "x" }).connectConfig.port).toBe(2299);
    }
    // Four distinct lookups, each spawned once: the second round is all cache hits.
    expect(stubs.calls).toHaveLength(4);
  });

  it("IdentityAgent's %r / %p reflect the caller's username and port", () => {
    const r = resolveConfig({ host: "foo", username: "carol", port: 2299 });
    expect(r.auth?.identityAgent).toBe("/agents/agent-2299-carol.sock");
  });

  it("a username starting with '-' is refused before any spawn", () => {
    for (const username of ["-oProxyCommand=touch x", "-x"]) {
      let err: unknown;
      try {
        resolveConfig({ host: "foo", username, password: "x" });
      } catch (e) {
        err = e;
      }
      expect(isInvalidHostError(err), username).toBe(true);
      expect((err as Error).message).toMatch(/username/);
    }
    expect(stubs.calls).toEqual([]);
  });

  it("a username OpenSSH's own client refuses never reaches -l (ssh would exit 255 on it)", () => {
    // ssh -G -l 'DOMAIN\svc' fails outright ("remote username contains invalid
    // characters"), which would cost the host its whole ssh_config resolution. ssh2 can
    // still log in with such a name, so the lookup runs without -l, as it always did.
    const r = resolveConfig({ host: "foo", username: "DOMAIN\\svc", password: "x" });
    expect(stubs.calls).toEqual([["-G", "--", "foo"]]);
    expect(r.connectConfig.host).toBe("127.0.0.1");
    expect(r.connectConfig.username).toBe("DOMAIN\\svc");
  });

  it("an out-of-range port is not passed as -p", () => {
    resolveConfig({ host: "foo", port: 70000, password: "x" });
    expect(stubs.calls).toEqual([["-G", "--", "foo"]]);
  });

  it("a username with glob characters never reaches -l (MSYS ssh would glob-expand it)", () => {
    // Measured: MSYS /usr/bin/ssh glob-expands an unquoted argv, so `-l '*'` became the
    // cwd's file names -- the login, then the `--`/host pushed out, and a FILE NAME
    // dialed as the host.
    for (const username of ["*", "a*", "a?c", "a[bx]c", "a{b,c}"]) {
      stubs.calls = [];
      clearSshConfigCache();
      const r = resolveConfig({ host: "foo", username, password: "x" });
      expect(stubs.calls, username).toEqual([["-G", "--", "foo"]]);
      expect(r.connectConfig.username).toBe(username);
    }
  });

  it("whitespace other than ssh's isspace() before a '-' does not cost the login its -l", () => {
    // ssh's valid_ruser refuses isspace()+'-'; a NO-BREAK SPACE is not isspace() in C.
    resolveConfig({ host: "foo", username: "a -b", password: "x" });
    expect(stubs.calls).toEqual([["-G", "-l", "a -b", "--", "foo"]]);
  });

  it("a ProxyJump hop whose login starts with '-' is refused naming the ProxyJump value", async () => {
    const r = resolveConfig({ host: "foo", password: "x" });
    r.proxyJump = "-x@bastion";
    stubs.calls = [];
    await expect(connectWithProxy(r)).rejects.toThrow(/ProxyJump "-x@bastion"/);
    expect(stubs.calls).toEqual([]);
  });
});

describe("configLookup / resolveScanTarget resolve with the same user and port", () => {
  it("configLookup passes -l / -p and keeps `--` before the host", async () => {
    const r = await configLookup("foo", { user: "deploy", port: 2299 });
    expect(stubs.calls).toEqual([["-G", "-l", "deploy", "-p", "2299", "--", "foo"]]);
    expect("error" in r).toBe(false);
    if (!("error" in r)) {
      expect(r.proxyJump).toBe("deploy-bastion");
      expect(r.port).toBe("2299");
    }
  });

  it("configLookup with neither: -G -- host", async () => {
    await configLookup("foo");
    expect(stubs.calls).toEqual([["-G", "--", "foo"]]);
  });

  it("configLookup refuses a username starting with '-' before any spawn", async () => {
    expect(await configLookup("foo", { user: "-oProxyCommand=x" })).toEqual({
      error: 'Invalid username: "-oProxyCommand=x"',
    });
    expect(stubs.calls).toEqual([]);
  });

  it("resolveScanTarget threads the port and user through", async () => {
    await resolveScanTarget("foo", 2299, "git");
    expect(stubs.calls).toEqual([["-G", "-l", "git", "-p", "2299", "--", "foo"]]);
  });
});

// The real client, against a temp -F config: pins the OpenSSH behaviour the fix relies
// on, not this file's model of it. Nothing is dialed -- `ssh -G` only prints.
describe.runIf(hasSsh && hasKeygen)("live ssh -G with a temp -F config", () => {
  beforeEach(() => {
    stubs.mode = "live";
    stubs.configFile = join(ROOT, "ssh_config").replace(/\\/g, "/");
    writeFileSync(
      stubs.configFile,
      [
        "Match user deploy",
        "  IdentityFile ~/deploy_key",
        "  ProxyJump deploy-bastion",
        "Host foo",
        "  HostName 127.0.0.1",
        "  User alice",
        "  Port 2200",
        "  IdentityAgent ~/agent-%p-%r.sock",
        "",
      ].join("\n"),
    );
  });

  it("deploy gets the Match block's ProxyJump and IdentityFile; alice does not", () => {
    const deploy = resolveConfig({ host: "foo", username: "deploy" });
    expect(deploy.proxyJump).toBe("deploy-bastion");
    expect(deploy.auth?.keyFile).toBe(deployKey);
    const alice = resolveConfig({ host: "foo", username: "alice" });
    expect(alice.proxyJump).toBeUndefined();
    expect(alice.auth?.keyFile).not.toBe(deployKey);
    // The config user is alice too, so a call with no username matches alice's.
    expect(resolveConfig({ host: "foo" }).proxyJump).toBeUndefined();
  });

  it("-l / -p reach IdentityAgent's %r / %p", () => {
    // ssh expands `~` with ITS idea of home, so only the expanded file name is compared.
    expect(resolveConfig({ host: "foo", username: "carol", port: 2299 }).auth?.identityAgent).toMatch(
      /agent-2299-carol\.sock$/,
    );
    expect(resolveConfig({ host: "foo" }).auth?.identityAgent).toMatch(/agent-2200-alice\.sock$/);
  });

  it("configLookup agrees with resolveConfig", async () => {
    const r = await configLookup("foo", { user: "deploy", port: 2299 });
    expect("error" in r ? r.error : r.proxyJump).toBe("deploy-bastion");
    expect("error" in r ? r.error : r.all.identityagent).toMatch(/agent-2299-deploy\.sock$/);
  });
});
