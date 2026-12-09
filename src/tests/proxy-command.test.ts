// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the ${VAR} strings here are literal ssh_config text under test, not templates.
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Server, utils } from "ssh2";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ConnectionPool } from "../pool.js";
import { connectViaProxyCommand, killLiveProxyTreesSync } from "../proxy-command.js";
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

const HOST_KEY = utils.generateKeyPairSync("ed25519").private;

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
  afterEach(() => {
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
      const encrypted = utils.generateKeyPairSync("ed25519", { passphrase: "pw", cipher: "aes256-cbc", rounds: 16 });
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
