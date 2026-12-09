// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the ${VAR} strings here are literal ssh_config text under test, not templates.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Server } from "ssh2";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ConnectionPool } from "../pool.js";
import {
  connectViaProxyCommand,
  killLiveProxyTreesSync,
  spawnProxyCommand,
  windowsDirectSpawn,
} from "../proxy-command.js";
import {
  classifySshFailure,
  clearSshConfigCache,
  connect,
  exec,
  expandProxyCommand,
  formatDiagnostics,
  isProxyCommandError,
  PROXY_COMMAND_ERROR_CODE,
  ProxyCommandError,
  resolveConfig,
} from "../ssh.js";
import { expandSshTokens, PROXY_COMMAND_TOKENS } from "../ssh-config.js";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// ProxyCommand support, against a REAL ssh2 server reached only through a real
// child process. The ProxyCommand is a small node script that bridges its stdio to
// the server's TCP port, which is exactly what `ssh -W`, `nc`, `cloudflared access
// ssh` and the SSM plugin do. `ssh -G` is answered from a table (SSH_G) so the
// result never depends on the developer's ~/.ssh/config; ssh-keygen gets "not
// available", so every host is unknown and accepted (the documented default).
// ---------------------------------------------------------------------------

const SSH_G = vi.hoisted(() => ({}) as Record<string, string[]>);

vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    runArgs: (cmd: string, args: string[]) => {
      if (cmd === "ssh" && args[0] === "-G") {
        const host = args[args.length - 1];
        const lines = SSH_G[host];
        return lines ? { stdout: lines.join("\n"), ok: true } : { stdout: "", ok: false };
      }
      return { stdout: "", ok: false };
    },
  });
});

const HOST_KEY = ed25519KeyPair().private;

let workDir = "";
let bridgeScript = "";
let failScript = "";
let eofBridgeScript = "";

// Keeps itself alive after stdin ends (the interval), so a test that sees it gone
// knows it was KILLED, not that it noticed EOF and exited on its own.
const BRIDGE_SOURCE = `
const net = require("node:net");
const fs = require("node:fs");
const [host, port, pidFile] = process.argv.slice(2);
if (pidFile) fs.writeFileSync(pidFile, String(process.pid));
const s = net.connect(Number(port), host);
process.stdin.pipe(s);
s.pipe(process.stdout);
s.on("error", (e) => { process.stderr.write("bridge: " + e.message); process.exit(2); });
setInterval(() => {}, 1e6);
`;

// Behaves like `ssh -W`, `nc -q0` and cloudflared: exits on its own (status 0) as soon
// as its stdin hits EOF. ssh2 ends the sock right after an auth failure, so this
// relay's exit races ssh2's own error -- the BRIDGE above can never show that race.
const EOF_BRIDGE_SOURCE = `
const net = require("node:net");
const [host, port] = process.argv.slice(2);
const s = net.connect(Number(port), host);
process.stdin.pipe(s);
s.pipe(process.stdout);
s.on("error", () => process.exit(2));
process.stdin.on("end", () => process.exit(0));
s.on("close", () => process.exit(0));
`;

// Exits before a single SSH byte, the way a refused `ssh -W` or an SSM plugin with
// no credentials does: a reason on stderr, then a non-zero status. 5000 bytes of
// padding prove the message carries only a bounded head of stderr.
const FAIL_SOURCE = `
process.stderr.write("bastion says no: credentials expired\\n" + "x".repeat(5000));
process.exit(3);
`;

beforeAll(() => {
  workDir = mkdtempSync(join(tmpdir(), "ssh-mcp-proxycommand-"));
  bridgeScript = join(workDir, "bridge.js");
  failScript = join(workDir, "fail.js");
  eofBridgeScript = join(workDir, "eof-bridge.js");
  writeFileSync(eofBridgeScript, EOF_BRIDGE_SOURCE);
  writeFileSync(bridgeScript, BRIDGE_SOURCE);
  writeFileSync(failScript, FAIL_SOURCE);
});
// Every bridge a test started must be dead before this file ends. vitest stops a fork
// worker with fork.kill() -- TerminateProcess on Windows, so no 'exit' hook runs -- and
// libuv's kill-on-close job then ends cmd.exe but not the relay it started (a grandchild
// breaks away from the job): any kill still in flight is lost and the relay is orphaned.
// Wait out the in-flight kills, then end any survivor so a failing test cannot leak one.
afterAll(async () => {
  if (!workDir) return;
  const pids = readdirSync(workDir)
    .filter((f) => f.startsWith("pid-"))
    .map((f) => readPid(join(workDir, f)))
    .filter((pid) => Number.isInteger(pid) && pid > 0)
    // Only a relay still alive NOW can be one this file leaked; a pid whose process
    // already exited may since have been reused by something unrelated.
    .filter(isAlive);
  await waitFor(() => !pids.some(isAlive), 5000);
  for (const pid of pids.filter(isAlive)) {
    try {
      process.kill(pid);
    } catch {
      // already gone
    }
  }
  rmSync(workDir, { recursive: true, force: true });
});

beforeEach(() => {
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
  vi.stubEnv("SSH_AUTH_SOCK", "");
  for (const k of Object.keys(SSH_G)) delete SSH_G[k];
  clearSshConfigCache();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

const q = (p: string) => `"${p}"`;

function bridgeCommand(pidFile?: string): string {
  return `${q(process.execPath)} ${q(bridgeScript)} %h %p${pidFile ? ` ${q(pidFile)}` : ""}`;
}

function sshG(alias: string, port: number, proxyCommand: string, extra: string[] = []): void {
  SSH_G[alias] = ["hostname 127.0.0.1", "user tester", `port ${port}`, `proxycommand ${proxyCommand}`, ...extra];
}

function startServer(
  banner: string,
  opts: { rejectAuth?: boolean } = {},
): Promise<{ port: number; connections: () => number; close: () => Promise<void> }> {
  let connections = 0;
  const server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
    connections++;
    client.on("error", () => {});
    client.on("authentication", (ctx) => (opts.rejectAuth ? ctx.reject() : ctx.accept()));
    client.on("ready", () => {
      client.on("session", (accept) => {
        const session = accept();
        session.on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write(`${banner}\n`);
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: (server.address() as AddressInfo).port,
        connections: () => connections,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(cond: () => boolean, ms = 5000): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (cond()) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return cond();
}

function readPid(pidFile: string): number {
  return Number(readFileSync(pidFile, "utf8"));
}

describe("ProxyCommand token expansion", () => {
  const ctx = {
    home: "/home/me",
    localUser: "me",
    localHost: "laptop.local",
    uid: "1000",
    host: "real.example",
    originalHost: "alias",
    port: 2200,
    remoteUser: "bob",
  };

  it("expands %h %n %p %r %k %% and nothing else, measured against OpenSSH 10.6p2", () => {
    expect(
      expandSshTokens("ssh -W %h:%p -l %r jump # %n %k %%", ctx, {
        tokens: PROXY_COMMAND_TOKENS,
        envVars: false,
      }),
    ).toBe("ssh -W real.example:2200 -l bob jump # alias alias %");
    // ssh fatals on these ("unknown key %C"): refuse rather than pass a bogus command.
    for (const t of ["%C", "%d", "%j", "%u", "%l", "%i"]) {
      expect(expandSshTokens(`x ${t}`, ctx, { tokens: PROXY_COMMAND_TOKENS, envVars: false })).toBeNull();
    }
  });

  it("leaves ${VAR} to the shell, as ssh does (measured: an unset var is not an error)", () => {
    expect(expandSshTokens("echo ${NOPE_UNSET}", ctx, { tokens: PROXY_COMMAND_TOKENS, envVars: false })).toBe(
      "echo ${NOPE_UNSET}",
    );
  });
});

describe("ProxyCommand resolution", () => {
  it("resolves the expanded command and does not dial the HostName directly", () => {
    SSH_G["via-pc"] = [
      "hostname real.example",
      "user bob",
      "port 2200",
      "proxycommand ssh -W %h:%p bastion",
      "proxyusefdpass no",
    ];
    const resolved = resolveConfig({ host: "via-pc", password: "x" });
    expect(resolved.proxyCommand).toBe("ssh -W real.example:2200 bastion");
    expect(resolved.proxyJump).toBeUndefined();
  });

  it("is absent for ProxyCommand none (ssh -G prints no line) and the literal none", () => {
    SSH_G.plain = ["hostname plain.example", "user bob", "port 22"];
    SSH_G.nonehost = ["hostname plain.example", "user bob", "port 22", "proxycommand none"];
    expect(resolveConfig({ host: "plain", password: "x" }).proxyCommand).toBeUndefined();
    expect(resolveConfig({ host: "nonehost", password: "x" }).proxyCommand).toBeUndefined();
  });

  it("never combines with ProxyJump: ProxyJump wins if ssh -G ever printed both", () => {
    // Measured: OpenSSH (10.6p2, Win32 9.5p2) prints only the first-obtained of the two.
    SSH_G.both = ["hostname h.example", "user bob", "port 22", "proxyjump bastion", "proxycommand nc %h %p"];
    const resolved = resolveConfig({ host: "both", password: "x" });
    expect(resolved.proxyJump).toBe("bastion");
    expect(resolved.proxyCommand).toBeUndefined();
  });

  it("refuses ProxyUseFdpass yes with a clear error", () => {
    SSH_G.fdpass = ["hostname h.example", "user bob", "port 22", "proxycommand nc %h %p", "proxyusefdpass yes"];
    let err: unknown;
    try {
      resolveConfig({ host: "fdpass", password: "x" });
    } catch (e) {
      err = e;
    }
    expect(isProxyCommandError(err)).toBe(true);
    expect((err as Error).message).toMatch(/ProxyUseFdpass/);
  });

  it("refuses a username carrying shell syntax before it can reach %r", () => {
    SSH_G.inj = ["hostname h.example", "user bob", "port 22", "proxycommand ssh -W %h:%p -l %r jump"];
    expect(() => resolveConfig({ host: "inj", username: "x;touch pwned", password: "x" })).toThrow(ProxyCommandError);
    expect(() => resolveConfig({ host: "inj", username: "$(id)", password: "x" })).toThrow(ProxyCommandError);
    // An ordinary login still works.
    expect(resolveConfig({ host: "inj", username: "deploy.user-1", password: "x" }).proxyCommand).toBe(
      "ssh -W h.example:22 -l deploy.user-1 jump",
    );
  });

  it("refuses % in a caller's %r: cmd.exe would expand %NAME% before parsing metacharacters", () => {
    SSH_G.pct = ["hostname h.example", "user bob", "port 22", "proxycommand ssh -W %h:%p -l %r jump"];
    // With EVIL="a&echo INJECTED" in the environment, cmd.exe runs `echo INJECTED`; even
    // with no such variable it would send a local secret (%SOME_TOKEN%) as the login.
    expect(() => resolveConfig({ host: "pct", username: "%EVIL%", password: "x" })).toThrow(ProxyCommandError);
    expect(() => resolveConfig({ host: "pct", username: "a%PATH%b", password: "x" })).toThrow(ProxyCommandError);
  });

  it.runIf(process.platform === "win32")("refuses % in any substituted value on Windows (cmd.exe expands it)", () => {
    SSH_G.pcthost = ["hostname fe80::1%PATH%", "user bob", "port 22", "proxycommand nc %h %p"];
    expect(() => resolveConfig({ host: "pcthost", password: "x" })).toThrow(ProxyCommandError);
  });

  it.runIf(process.platform !== "win32")("keeps an IPv6 zone id in %h on POSIX, where % is not shell syntax", () => {
    SSH_G.zone = ["hostname fe80::1%eth0", "user bob", "port 22", "proxycommand nc %h %p"];
    expect(resolveConfig({ host: "zone", password: "x" }).proxyCommand).toBe("nc fe80::1%eth0 22");
  });

  it("vets %r only when the CALLER supplied it, as OpenSSH 9.6 vets only a command-line user", () => {
    // ssh_config User (or the local-user default ssh -G prints) is the operator's own
    // config, which ssh itself substitutes unvetted: `User DOMAIN\user` must keep working.
    SSH_G.dom = ["hostname h.example", "user DOMAIN\\svc", "port 22", "proxycommand ssh -W %h:%p -l %r jump"];
    expect(resolveConfig({ host: "dom", password: "x" }).proxyCommand).toBe("ssh -W h.example:22 -l DOMAIN\\svc jump");
    // The same text from the caller is still refused.
    expect(() => resolveConfig({ host: "dom", username: "DOMAIN\\svc", password: "x" })).toThrow(ProxyCommandError);
  });

  describe("on Windows every substituted value is ASCII", () => {
    const realPlatform = process.platform;
    const base = { host: "h.example", originalHost: "h.example", port: 22, remoteUser: "bob" };
    const onPlatform = <T>(platform: NodeJS.Platform, fn: () => T): T => {
      Object.defineProperty(process, "platform", { value: platform, configurable: true });
      try {
        return fn();
      } finally {
        Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
      }
    };

    it('refuses a non-ASCII letter Windows best-fit maps to a quote (U+02BA -> ")', () => {
      // Measured: an ANSI-argv child printed `[xʺ]` as `[x"]`, so a "letter" ends
      // a quoted argument cmd.exe already parsed.
      for (const remoteUser of ["xʺ&calc", "xʺ", "josé"]) {
        expect(() => onPlatform("win32", () => expandProxyCommand("ssh -l %r j", { ...base, remoteUser }))).toThrow(
          ProxyCommandError,
        );
      }
      // A host-shaped value is an IDN label: its punycode form is what reaches cmd.exe.
      expect(
        onPlatform("win32", () => expandProxyCommand("nc %h %p # %n %k", { ...base, host: "xʺ", originalHost: "xʺ" })),
      ).toBe("nc xn--x-v6a 22 # xn--x-v6a xn--x-v6a");
      // One that is not a hostname at all is refused rather than converted.
      expect(() =>
        onPlatform("win32", () => expandProxyCommand("nc %k %p", { ...base, hostKeyAlias: "xʺ y" })),
      ).toThrow(ProxyCommandError);
      // POSIX passes argv as UTF-8 bytes; a non-ASCII login is a login there.
      expect(onPlatform("linux", () => expandProxyCommand("ssh -l %r j", { ...base, remoteUser: "josé" }))).toBe(
        "ssh -l josé j",
      );
    });

    it("substitutes the punycode form of an IDN host for %h / %n / %k there, and keeps it on POSIX", () => {
      const idn = { ...base, host: "bücher.de", originalHost: "bücher.de" };
      expect(onPlatform("win32", () => expandProxyCommand("nc %h %p # %n %k", idn))).toBe(
        "nc xn--bcher-kva.de 22 # xn--bcher-kva.de xn--bcher-kva.de",
      );
      expect(onPlatform("linux", () => expandProxyCommand("nc %h %p", idn))).toBe("nc bücher.de 22");
    });

    it("still accepts an ordinary login and an IPv6 literal there", () => {
      expect(
        onPlatform("win32", () =>
          expandProxyCommand("ssh -W [%h]:%p -l %r j", { ...base, host: "fe80::1", remoteUser: "deploy.user-1" }),
        ),
      ).toBe("ssh -W [fe80::1]:22 -l deploy.user-1 j");
    });
  });

  it("refuses a %p that is not an integer port: library callers can pass a string", () => {
    const base = { host: "h.example", originalHost: "h.example", remoteUser: "bob" };
    for (const port of ["22;touch pwned", "22 x", 0, 65536, 22.5, -1, "", "0x16"]) {
      expect(() => expandProxyCommand("nc %h %p", { ...base, port: port as number })).toThrow(ProxyCommandError);
    }
    expect(expandProxyCommand("nc %h %p", { ...base, port: 65535 })).toBe("nc h.example 65535");
    // A port the template never substitutes is not this function's business.
    expect(expandProxyCommand("nc %h 22", { ...base, port: "x" as unknown as number })).toBe("nc h.example 22");
  });

  it("refuses a ProxyCommand with a token ssh itself rejects", () => {
    SSH_G.badtok = ["hostname h.example", "user bob", "port 22", "proxycommand nc %C"];
    expect(() => resolveConfig({ host: "badtok", password: "x" })).toThrow(/%C|token/);
  });
});

describe("ProxyCommand failure diagnostics", () => {
  it("classifies a ProxyCommand failure as network and names the command, with no agent/key checks", async () => {
    SSH_G.diag = ["hostname h.example", "user bob", "port 22", "proxycommand nc %h %p"];
    const resolved = resolveConfig({ host: "diag" });
    const err = new ProxyCommandError("ProxyCommand exited", { command: "nc h.example 22" });
    expect(err.code).toBe(PROXY_COMMAND_ERROR_CODE);
    expect(classifySshFailure(err, resolved)).toBe("network");
    const text = await formatDiagnostics("diag", undefined, { kind: "network", resolved });
    expect(text).toContain("ProxyCommand");
    expect(text).toContain("nc h.example 22");
    expect(text).not.toContain("SSH Agent");
    expect(text).not.toContain("SSH Keys");
  });
});

// A fresh proxy-command module whose spawn() hands back fakes, so the child's events can
// be driven exactly: a second 'error', an exit Node observed before our own kill.
describe("ProxyCommand child events (fake child)", () => {
  const realPlatform = process.platform;
  // Every fake child is closed after its test, so none stays in the module's `live` set: the
  // exit hook each fresh module installs would otherwise signal the made-up PID 4242 -- a
  // real process group on a POSIX machine -- when the test worker exits.
  const fakeChildren: import("node:events").EventEmitter[] = [];
  afterEach(() => {
    for (const c of fakeChildren.splice(0)) c.emit("close", null, "SIGTERM");
    Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
    vi.doUnmock("node:child_process");
    vi.resetModules();
  });

  async function loadWithFakeSpawn() {
    const { EventEmitter } = await import("node:events");
    const { PassThrough } = await import("node:stream");
    const spawned: Array<{ command: string; args: unknown }> = [];
    const child = Object.assign(new EventEmitter(), {
      pid: 4242,
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      kill: () => true,
    });
    fakeChildren.push(child);
    vi.resetModules();
    vi.doMock("node:child_process", async (importOriginal) => ({
      ...(await importOriginal<typeof import("node:child_process")>()),
      spawn: (command: string, args: unknown) => {
        spawned.push({ command, args });
        // The first spawn is the ProxyCommand; any later one is a taskkill.
        return spawned.length === 1 ? child : new EventEmitter();
      },
    }));
    const mod = await import("../proxy-command.js");
    return { mod, child, spawned };
  }

  it("a second child 'error' (a failed kill) is handled, not uncaught", async () => {
    const { mod, child } = await loadWithFakeSpawn();
    const pending = mod.connectViaProxyCommand({ host: "x", port: 22, username: "u", password: "p" }, "relay");
    child.emit("error", new Error("spawn EACCES"));
    expect(isProxyCommandError(await pending.catch((e: unknown) => e))).toBe(true);
    // EventEmitter throws synchronously on an 'error' with no listener.
    expect(() => child.emit("error", new Error("kill EPERM"))).not.toThrow();
  });

  it("on Windows, a child already reaped is not taskkill'ed by a PID that may be reused", async () => {
    Object.defineProperty(process, "platform", { value: "win32", configurable: true });
    const { mod, child, spawned } = await loadWithFakeSpawn();
    const pending = mod.connectViaProxyCommand({ host: "x", port: 22, username: "u", password: "p" }, "relay");
    child.emit("exit", 1, null);
    child.emit("close", 1, null);
    expect(isProxyCommandError(await pending.catch((e: unknown) => e))).toBe(true);
    expect(spawned.map((s) => s.command)).toEqual(["relay"]);
  });

  it("on POSIX, the exit backstop follows SIGTERM with SIGKILL for a group still alive", async () => {
    // A relay that ignores SIGTERM (SIG_IGN inherited across exec, a wrapper trapping TERM)
    // outlived ssh-mcp: killProxyTree's SIGKILL escalation is an unref'd 2s timer, and the
    // process exits long before it -- the exit hook is the last moment there is.
    Object.defineProperty(process, "platform", { value: "linux", configurable: true });
    const { mod, child } = await loadWithFakeSpawn();
    const pending = mod.connectViaProxyCommand({ host: "x", port: 22, username: "u", password: "p" }, "relay");
    const signals: Array<[number, string | number | undefined]> = [];
    const killSpy = vi.spyOn(process, "kill").mockImplementation((pid, signal) => {
      signals.push([pid, signal]);
      return true; // every group still alive, as with a TERM-ignoring relay
    });
    try {
      mod.killLiveProxyTreesSync();
    } finally {
      killSpy.mockRestore();
    }
    expect(signals.filter(([pid]) => pid === -4242).map(([, s]) => s)).toEqual(["SIGTERM", 0, "SIGKILL"]);
    child.emit("exit", null, "SIGKILL");
    child.emit("close", null, "SIGKILL");
    await pending.catch(() => {});
  });

  it("on POSIX, the exit backstop sends no SIGKILL to a group that is already gone", async () => {
    Object.defineProperty(process, "platform", { value: "linux", configurable: true });
    const { mod, child } = await loadWithFakeSpawn();
    const pending = mod.connectViaProxyCommand({ host: "x", port: 22, username: "u", password: "p" }, "relay");
    const signals: Array<string | number | undefined> = [];
    const killSpy = vi.spyOn(process, "kill").mockImplementation((_pid, signal) => {
      signals.push(signal);
      if (signal === 0) throw Object.assign(new Error("kill ESRCH"), { code: "ESRCH" });
      return true;
    });
    try {
      mod.killLiveProxyTreesSync();
    } finally {
      killSpy.mockRestore();
    }
    expect(signals).toEqual(["SIGTERM", 0]);
    child.emit("exit", 0, null);
    child.emit("close", 0, null);
    await pending.catch(() => {});
  });

  it("on Windows, a child still running is taskkill'ed with its tree", async () => {
    Object.defineProperty(process, "platform", { value: "win32", configurable: true });
    const { mod, child, spawned } = await loadWithFakeSpawn();
    const pending = mod.connectViaProxyCommand({ host: "x", port: 22, username: "u", password: "p" }, "relay");
    child.emit("error", new Error("boom"));
    await pending.catch(() => {});
    expect(spawned).toHaveLength(2);
    expect(spawned[1].command).toMatch(/taskkill\.exe$/);
    expect(spawned[1].args).toEqual(["/pid", "4242", "/T", "/F"]);
  });
});

describe("Windows: which ProxyCommands run without cmd.exe (windowsDirectSpawn)", () => {
  // Pure: a fake filesystem, PATH and cwd, so these rows run on every platform.
  const files = new Set(
    [
      "C:\\work\\local.exe",
      "C:\\tools\\relay.exe",
      "C:\\tools\\both.cmd",
      "C:\\bin\\both.exe",
      "C:\\tools\\wrap.cmd",
      "C:\\tools\\script.js",
      "C:\\tools\\old.com",
      "C:\\Program Files\\nodejs\\node.exe",
      "C:\\tools\\echo.exe",
    ].map((f) => f.toLowerCase()),
  );
  const opts = {
    cwd: "C:\\work",
    env: { PATH: 'C:\\tools;"C:\\bin";C:\\Program Files\\nodejs', PATHEXT: ".com;.exe;.bat;.cmd;.js" },
    fileExists: (p: string) => files.has(p.toLowerCase()),
  };
  const d = (cmd: string) => windowsDirectSpawn(cmd, opts);

  it("spawns a .exe / .com found by cmd.exe's search directly, the rest of the line verbatim", () => {
    expect(d('relay -W host:22  "a b" c\\d')).toEqual({
      file: "C:\\tools\\relay.exe",
      argv0: "relay",
      args: [' -W host:22  "a b" c\\d'],
    });
    expect(d("   relay")).toEqual({ file: "C:\\tools\\relay.exe", argv0: "relay", args: [] });
    // cmd.exe hands the program `<token> <rest of the line>`: one added space, then the
    // rest with its own leading whitespace (measured: `rawcl a b` arrives as
    // `rawcl  a b`). Node builds argv0 + " " + args[0], so the rest goes over untrimmed.
    expect(d("relay   a  b ")?.args).toEqual(["   a  b "]);
    expect(d("relay ")?.args).toEqual([" "]);
    expect(d("relay\ta")?.args).toEqual(["\ta"]);
    expect(d("old x")?.file).toBe("C:\\tools\\old.com");
    expect(d("relay.exe x")?.file).toBe("C:\\tools\\relay.exe");
    // Quoted, with spaces and forward slashes; argv0 keeps the quotes as written.
    expect(d('"C:/Program Files/nodejs/node.exe" bridge.js')).toEqual({
      file: "C:\\Program Files\\nodejs\\node.exe",
      argv0: '"C:/Program Files/nodejs/node.exe"',
      args: [" bridge.js"],
    });
    // The current directory is searched before PATH, as cmd.exe searches it...
    expect(d("local")?.file).toBe("C:\\work\\local.exe");
    // ...unless NoDefaultCurrentDirectoryInExePath is set.
    expect(
      windowsDirectSpawn("local", { ...opts, env: { ...opts.env, NoDefaultCurrentDirectoryInExePath: "1" } }),
    ).toBe(null);
  });

  it("falls back to cmd.exe for cmd syntax: operators, escapes and blocks outside quotes, % and ! anywhere", () => {
    for (const cmd of [
      "relay a & calc",
      "relay a | more",
      "relay < in",
      "relay > out",
      "relay a^&b",
      "relay (x)",
      'relay "%USERPROFILE%"',
      "relay %h",
      'relay "a!b"',
      "relay a\nb",
      "@relay x",
      'relay "unbalanced',
      // U+FEFF is JS whitespace but not a cmd separator (measured: cmd runs "relay<FEFF>x").
      `relay${String.fromCharCode(0xfeff)}x`,
    ]) {
      expect(d(cmd), cmd).toBeNull();
    }
    // Inside double quotes the operators are literal text to cmd, so no cmd is needed.
    expect(d('relay "a & b" "c|d" "(e)" "f^g"')?.file).toBe("C:\\tools\\relay.exe");
  });

  it("falls back to cmd.exe for a .bat/.cmd, a builtin, another extension, or no match", () => {
    expect(d("wrap x")).toBeNull(); // .cmd: Node will not spawn one without a shell
    expect(d("wrap.cmd x")).toBeNull();
    // PATH order is directory-major: cmd.exe finds C:\tools\both.cmd before C:\bin\both.exe.
    expect(d("both x")).toBeNull();
    expect(d("script x")).toBeNull(); // .js: cmd ShellExecutes it
    expect(d("echo hi")).toBeNull(); // a builtin wins over C:\tools\echo.exe
    expect(d("echo.exe hi")).toBeNull(); // cmd reads `echo.` as the builtin
    expect(d("missing x")).toBeNull();
    // Program tokens whose cmd.exe parsing is not pinned: a bare `/`, cmd's extra
    // delimiters, a quote mid-word, a quoted token run into the next word.
    for (const cmd of ["C:/tools/relay.exe x", "relay,x", "relay;x", "relay=x", 're"lay" x', '"relay"x']) {
      expect(d(cmd), cmd).toBeNull();
    }
  });
});

// Real processes, real cmd.exe: what the relay receives must not depend on which path
// started it.
describe.runIf(process.platform === "win32")("Windows ProxyCommand spawn shapes (real processes)", () => {
  let echoScript = "";
  let wrapperCmd = "";
  beforeAll(() => {
    echoScript = join(workDir, "echo argv.js");
    writeFileSync(echoScript, "process.stdout.write(JSON.stringify(process.argv.slice(2)));");
    wrapperCmd = join(workDir, "wrap.cmd");
    writeFileSync(wrapperCmd, `@${q(process.execPath)} ${q(echoScript)} %*\r\n`);
  });

  function output(child: import("node:child_process").ChildProcess): Promise<string> {
    return new Promise((resolve, reject) => {
      let out = "";
      child.stdout?.on("data", (c: Buffer) => {
        out += c.toString();
      });
      child.on("error", reject);
      child.on("close", () => resolve(out));
      child.stdin?.end();
    });
  }

  it("a direct spawn hands the program exactly the argv cmd.exe would: spaces, quotes, backslashes", async () => {
    const node = q(process.execPath);
    const rows = [
      `${node} ${q(echoScript)} a b`,
      `${node} ${q(echoScript)} "a b" c`,
      `${node} ${q(echoScript)} "a \\"q\\" b" c`,
      `${node} ${q(echoScript)} a\\\\b "c\\\\" d`,
      `${node} ${q(echoScript)} "" "" e`,
      `${node} ${q(echoScript)} a"b c"d`,
      `${node} ${q(echoScript)}    spaced   out   `,
      `${node} ${q(echoScript)} "a & b" "c|d" "(e)" "f^g"`,
      `${node} ${q(echoScript)} 'single quoted' a=b c,d e;f`,
      `${q(process.execPath.replace(/\\/g, "/"))} ${q(echoScript)} "trailing\\\\"`,
    ];
    for (const cmd of rows) {
      expect(windowsDirectSpawn(cmd), cmd).not.toBeNull();
      const viaCmd = await output(spawn(cmd, { shell: true, windowsHide: true, stdio: "pipe" }));
      const viaProxy = await output(spawnProxyCommand(cmd));
      expect(viaProxy, cmd).toBe(viaCmd);
      expect(JSON.parse(viaProxy).length, cmd).toBeGreaterThan(0);
    }
    // Spot-check one row against the MSVC rules themselves, not just against cmd.exe.
    expect(JSON.parse(await output(spawnProxyCommand(rows[2])))).toEqual(['a "q" b', "c"]);
    expect(JSON.parse(await output(spawnProxyCommand(rows[3])))).toEqual(["a\\\\b", "c\\", "d"]);
  });

  it("a command with cmd syntax and a .cmd still go through cmd.exe and still work", async () => {
    const piped = `${q(process.execPath)} ${q(echoScript)} piped | more`;
    expect(windowsDirectSpawn(piped)).toBeNull();
    expect((await output(spawnProxyCommand(piped))).trim()).toBe('["piped"]');
    const viaCmdFile = `${q(wrapperCmd)} "x y" z`;
    expect(windowsDirectSpawn(viaCmdFile)).toBeNull();
    expect(JSON.parse(await output(spawnProxyCommand(viaCmdFile)))).toEqual(["x y", "z"]);
  });
});

describe("ProxyCommand over a real ssh2 server", () => {
  it("runs a command through the ProxyCommand child, never dialing the server directly", async () => {
    const server = await startServer("via-proxycommand");
    try {
      // HostName points at a name that cannot resolve: only the ProxyCommand (which is
      // handed %p, not %h) can reach the server, so a direct dial would ENOTFOUND.
      SSH_G.pc = [
        "hostname unreachable.invalid",
        "user tester",
        `port ${server.port}`,
        `proxycommand ${q(process.execPath)} ${q(bridgeScript)} 127.0.0.1 %p`,
      ];
      const client = await connect({ host: "pc", password: "x" });
      try {
        const result = await exec(client, "hostname");
        expect(result.stdout.trim()).toBe("via-proxycommand");
      } finally {
        client.end();
      }
    } finally {
      await server.close();
    }
  });

  it("kills the ProxyCommand child (and its tree) when the connection closes", async () => {
    const server = await startServer("x");
    const pidFile = join(workDir, "pid-close");
    try {
      sshG("pcclose", server.port, bridgeCommand(pidFile));
      const client = await connect({ host: "pcclose", password: "x" });
      expect(await waitFor(() => existsSync(pidFile))).toBe(true);
      const pid = readPid(pidFile);
      expect(isAlive(pid)).toBe(true);
      client.end();
      expect(await waitFor(() => !isAlive(pid))).toBe(true);
    } finally {
      await server.close();
    }
  });

  it("the process-exit backstop kills a live ProxyCommand's whole tree synchronously", async () => {
    // process.once("exit") runs killLiveProxyTreesSync: nothing asynchronous happens after
    // it, so the tree must be gone when it returns. On Windows the child is cmd.exe and the
    // relay its grandchild; killing cmd.exe alone (child.kill) orphaned the relay -- two of
    // these bridges outlived every vitest run of this file, whose worker exited before the
    // async pool-drain kill landed.
    const server = await startServer("x");
    const pidFile = join(workDir, "pid-exit-hook");
    try {
      const client = await connectViaProxyCommand(
        { host: "127.0.0.1", port: server.port, username: "u", password: "x" },
        `${q(process.execPath)} ${q(bridgeScript)} 127.0.0.1 ${server.port} ${q(pidFile)}`,
      );
      try {
        expect(await waitFor(() => existsSync(pidFile))).toBe(true);
        const pid = readPid(pidFile);
        expect(isAlive(pid)).toBe(true);
        killLiveProxyTreesSync();
        // POSIX delivers SIGTERM asynchronously; Windows' taskkill /F has returned by now.
        if (process.platform === "win32") expect(isAlive(pid)).toBe(false);
        else expect(await waitFor(() => !isAlive(pid), 2000)).toBe(true);
      } finally {
        client.end();
      }
    } finally {
      await server.close();
    }
  });

  // The leak this pins: an MCP client ends ssh-mcp with SIGTERM/SIGKILL, which on Windows
  // is TerminateProcess -- no exit hook, no taskkill backstop. Only libuv's kill-on-close
  // job is left, and it holds the relay only when the relay is a DIRECT child. Under
  // cmd.exe the relay broke away from the job and outlived the host (measured: this test
  // fails with the cmd.exe spawn). The host is a separate node process running this
  // source (type stripping), connected through a relay that ignores stdin EOF. This pins
  // the relay process only: a NATIVE relay's own children are outside the job and can
  // still survive (a node relay's die, as node jobs its children), which no fix here closes.
  it.runIf(process.platform === "win32" && Boolean((process.features as { typescript?: unknown }).typescript))(
    "a direct-spawned relay dies when its host process is force-killed (TerminateProcess)",
    async () => {
      const server = await startServer("x");
      const pidFile = join(workDir, "pid-forcekill");
      const hostScript = join(workDir, "host.mjs");
      writeFileSync(
        hostScript,
        `import { pathToFileURL } from "node:url";
const [modPath, port, command] = process.argv.slice(2);
const { connectViaProxyCommand } = await import(pathToFileURL(modPath).href);
await connectViaProxyCommand({ host: "127.0.0.1", port: Number(port), username: "u", password: "x" }, command);
process.stdout.write("ready\\n");
setInterval(() => {}, 1e6);
`,
      );
      const command = `${q(process.execPath)} ${q(bridgeScript)} 127.0.0.1 ${server.port} ${q(pidFile)}`;
      expect(windowsDirectSpawn(command)).not.toBeNull();
      const host = spawn(
        process.execPath,
        [hostScript, join(import.meta.dirname, "..", "proxy-command.ts"), String(server.port), command],
        { stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
      );
      let hostErr = "";
      host.stderr?.on("data", (c: Buffer) => {
        hostErr += c.toString();
      });
      try {
        const ready = await new Promise<boolean>((resolve) => {
          host.stdout?.on("data", (c: Buffer) => {
            if (c.toString().includes("ready")) resolve(true);
          });
          host.once("exit", () => resolve(false));
        });
        expect(ready, hostErr).toBe(true);
        expect(await waitFor(() => existsSync(pidFile))).toBe(true);
        const relay = readPid(pidFile);
        expect(isAlive(relay)).toBe(true);
        const hostExited = new Promise((r) => host.once("exit", r));
        host.kill(); // TerminateProcess on Windows
        await hostExited;
        expect(await waitFor(() => !isAlive(relay), 5000)).toBe(true);
      } finally {
        host.kill();
        await server.close();
      }
    },
  );

  it("kills the child on a handshake/auth failure and keeps ssh2's auth error", async () => {
    const server = await startServer("x", { rejectAuth: true });
    const pidFile = join(workDir, "pid-auth");
    try {
      sshG("pcauth", server.port, bridgeCommand(pidFile));
      const err = await connect({ host: "pcauth", password: "wrong" }).catch((e: unknown) => e);
      expect((err as Error).message).toMatch(/All configured authentication methods failed/);
      expect(isProxyCommandError((err as Error).cause ?? err)).toBe(false);
      expect(await waitFor(() => existsSync(pidFile))).toBe(true);
      const pid = readPid(pidFile);
      expect(await waitFor(() => !isAlive(pid))).toBe(true);
    } finally {
      await server.close();
    }
  });

  it("keeps ssh2's auth error when the relay exits on its own once ssh2 ends the sock", async () => {
    const server = await startServer("x", { rejectAuth: true });
    try {
      sshG("pceofauth", server.port, `${q(process.execPath)} ${q(eofBridgeScript)} %h %p`);
      const resolved = resolveConfig({ host: "pceofauth", password: "wrong" });
      const err = (await connect({ host: "pceofauth", password: "wrong" }).catch((e: unknown) => e)) as Error;
      expect(err.message).toMatch(/All configured authentication methods failed/);
      const root = (err.cause ?? err) as Error;
      expect(isProxyCommandError(root)).toBe(false);
      expect(classifySshFailure(root, resolved)).toBe("auth");
    } finally {
      await server.close();
    }
  });

  it("keeps ssh2's host-key rejection when the relay exits on its own", async () => {
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    const server = await startServer("x");
    try {
      sshG("pceofhk", server.port, `${q(process.execPath)} ${q(eofBridgeScript)} %h %p`);
      const err = (await connect({ host: "pceofhk", password: "x" }).catch((e: unknown) => e)) as Error;
      expect(err.message).toMatch(/Host denied|known_hosts/);
      expect(isProxyCommandError((err.cause ?? err) as Error)).toBe(false);
    } finally {
      await server.close();
    }
  });

  it("ignores a non-last ProxyJump hop's own ProxyCommand before expanding it", async () => {
    // j2's ProxyCommand uses %C, which expansion refuses; the explicit chain is j2's
    // route, so that command must never be looked at. j1 fails fast via its own
    // ProxyCommand, proving the chain got past j2's resolution to the first dial.
    SSH_G.mhtarget = ["hostname 127.0.0.1", "user u", "port 22", "proxyjump mhj1,mhj2"];
    // Distinct ports: connectWithProxy's loop check keys on host:port.
    SSH_G.mhj2 = ["hostname 127.0.0.1", "user u", "port 2202", "proxycommand nc %C", "proxyusefdpass yes"];
    SSH_G.mhj1 = ["hostname 127.0.0.1", "user u", "port 2201", `proxycommand ${q(process.execPath)} ${q(failScript)}`];
    const err = (await connect({ host: "mhtarget", password: "x" }).catch((e: unknown) => e)) as Error;
    expect(err.message).toContain("bastion says no");
    expect(err.message).not.toMatch(/ProxyUseFdpass|token ssh does not expand/);
  });

  it("reports a child that exits early as a ProxyCommand error carrying a bounded head of its stderr", async () => {
    sshG("pcfail", 22, `${q(process.execPath)} ${q(failScript)}`);
    const err = (await connect({ host: "pcfail", password: "x" }).catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(Error);
    const root = (err.cause ?? err) as Error;
    expect(isProxyCommandError(root)).toBe(true);
    expect(err.message).toContain("bastion says no: credentials expired");
    expect(err.message).toMatch(/exit(ed)? (with )?(code|status) 3/);
    // Bounded: 5000 padding bytes were written, the message keeps ~2 KB of them.
    expect(root.message.length).toBeLessThan(3000);
    // Diagnosed as a ProxyCommand (network) failure: no agent/key noise.
    expect(err.message).toContain("ProxyCommand");
    expect(err.message).not.toContain("SSH Agent");
  });

  it("a synchronous connect() throw rejects cleanly: the sock's premature-close error is never unhandled", async () => {
    // ssh2 parses privateKey inside connect() and throws BEFORE attaching its own sock
    // listeners. Killing the child then closes its pipes and the Duplex emits
    // ERR_STREAM_PREMATURE_CLOSE; with no listener that was an uncaught exception that
    // took the whole MCP server down (and fails this vitest worker).
    const server = await startServer("x");
    const pidFile = join(workDir, "pid-syncthrow");
    const uncaught: unknown[] = [];
    const onUncaught = (e: unknown) => uncaught.push(e);
    process.on("uncaughtException", onUncaught);
    try {
      const encrypted = ed25519KeyPair({ passphrase: "pw", cipher: "aes256-cbc", rounds: 16 });
      for (const privateKey of ["garbage, not a key", encrypted.private]) {
        const err = await connectViaProxyCommand(
          { host: "x", port: server.port, username: "u", privateKey },
          `${q(process.execPath)} ${q(bridgeScript)} 127.0.0.1 ${server.port} ${q(pidFile)}`,
        ).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(Error);
        expect(isProxyCommandError(err)).toBe(false);
      }
      // Let the killed child's pipes close and any stray stream error surface.
      await new Promise((r) => setTimeout(r, 1500));
      expect(uncaught).toEqual([]);
      if (existsSync(pidFile)) expect(await waitFor(() => !isAlive(readPid(pidFile)))).toBe(true);
    } finally {
      process.off("uncaughtException", onUncaught);
      await server.close();
    }
  });

  it("reports a ProxyCommand that is not a runnable program", async () => {
    sshG("pcmissing", 22, "ssh-mcp-definitely-not-a-command-xyz %h %p");
    const err = (await connect({ host: "pcmissing", password: "x" }).catch((e: unknown) => e)) as Error;
    expect(isProxyCommandError(err.cause ?? err)).toBe(true);
    expect(err.message).toContain("ssh-mcp-definitely-not-a-command-xyz");
  });

  it("keys the pool on the expanded ProxyCommand: two routes to one user@host:port never share", async () => {
    const server = await startServer("pooled");
    const pool = new ConnectionPool();
    try {
      // Same resolved user, host and port; only the ProxyCommand differs. The bridge's
      // third argument is a pid file, so the distinguishing paths live in workDir --
      // a bare `a` / `b` was written into the repo root.
      sshG("route-a", server.port, bridgeCommand(join(workDir, "pid-route-a")));
      sshG("route-b", server.port, bridgeCommand(join(workDir, "pid-route-b")));
      const a = await pool.acquire({ host: "route-a", password: "x" });
      const b = await pool.acquire({ host: "route-b", password: "x" });
      expect(a).not.toBe(b);
      expect(pool.connectCount).toBe(2);
      // Same route again: a pool hit, not a third dial.
      const a2 = await pool.acquire({ host: "route-a", password: "x" });
      expect(a2).toBe(a);
      expect(pool.connectCount).toBe(2);
      pool.release(a);
      pool.release(a2);
      pool.release(b);
      // Draining the pool ends both connections, and that must take each route's relay
      // with it. The bridge ignores stdin EOF, so only a kill ends it.
      const pids = ["pid-route-a", "pid-route-b"].map((f) => readPid(join(workDir, f)));
      expect(pids.every(isAlive)).toBe(true);
      pool.drain();
      expect(await waitFor(() => !pids.some(isAlive))).toBe(true);
    } finally {
      pool.drain();
      await server.close();
    }
  });
});
