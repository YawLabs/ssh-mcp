import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BaseAgent, type Client, type Connection, type ParsedKey, Server, utils } from "ssh2";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { connectViaProxyCommand, isProxyCommandError, isRecoverableAuthError } from "../proxy-command.js";
import { classifySshFailure, exec } from "../ssh.js";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// connectViaProxyCommand and RECOVERABLE ssh2 errors, against a real ssh2 server
// reached only through a real ProxyCommand child (a node stdio<->TCP bridge).
//
// An agent key that fails to sign (a FIDO key nobody touched, a cancelled pinentry) is
// emitted by ssh2 as an `error` with level "agent" -- and then ssh2 goes on to the next
// key. The ProxyCommand pre-ready path used to treat that first error as the end of the
// dial: it reported an auth failure (and killed the relay) for a connection ssh2 was
// about to complete with the next key. connectRaw and the ProxyJump tunnel wait past it
// (settleConnection in ssh.ts); this path must too.
// ---------------------------------------------------------------------------

const HOST_KEY = ed25519KeyPair().private;
const parsed = (pem: string) => utils.parseKey(pem) as ParsedKey;
const KEY_1 = parsed(ed25519KeyPair().private);
const KEY_2 = parsed(ed25519KeyPair().private);

// Keeps itself alive after stdin ends, so a relay seen gone was KILLED.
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

let workDir = "";
let bridgeScript = "";
let pidSeq = 0;
const pidFiles: string[] = [];

beforeAll(() => {
  workDir = mkdtempSync(join(tmpdir(), "ssh-mcp-pc-recoverable-"));
  bridgeScript = join(workDir, "bridge.js");
  writeFileSync(bridgeScript, BRIDGE_SOURCE);
});

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});

afterAll(async () => {
  // No relay this file started may outlive it (see proxy-command.test.ts's afterAll).
  const pids = pidFiles.filter(existsSync).map(readPid).filter(isAlive);
  await waitFor(() => !pids.some(isAlive), 5000);
  for (const pid of pids.filter(isAlive)) {
    try {
      process.kill(pid);
    } catch {
      // already gone
    }
  }
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

const q = (p: string) => `"${p}"`;

function bridge(port: number): { command: string; pidFile: string } {
  const pidFile = join(workDir, `pid-${++pidSeq}`);
  pidFiles.push(pidFile);
  return { command: `${q(process.execPath)} ${q(bridgeScript)} 127.0.0.1 ${port} ${q(pidFile)}`, pidFile };
}

function readPid(pidFile: string): number {
  return Number(readFileSync(pidFile, "utf8"));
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
    await new Promise((r) => setTimeout(r, 25));
  }
  return cond();
}

function within<T>(p: Promise<T>, ms: number): Promise<{ ok: true; value: T } | { ok: false; err: any } | "pending"> {
  return Promise.race([
    p.then(
      (value) => ({ ok: true as const, value }),
      (err) => ({ ok: false as const, err }),
    ),
    new Promise<"pending">((r) => setTimeout(() => r("pending"), ms)),
  ]);
}

interface SshServer {
  port: number;
  authenticated: number;
  live: Set<Connection>;
}

/** Accepts a publickey in `authorized`; an exec answers `ok`. */
async function sshServer(authorized: ParsedKey[]): Promise<SshServer> {
  const allowed = authorized.map((k) => k.getPublicSSH().toString("base64"));
  const state: SshServer = { port: 0, authenticated: 0, live: new Set() };
  const server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
    state.live.add(client);
    client.on("close", () => state.live.delete(client));
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      if (ctx.method === "publickey" && allowed.includes(ctx.key.data.toString("base64"))) return ctx.accept();
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      state.authenticated++;
      client.on("session", (accept) => {
        accept().on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write("ok\n");
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  state.port = (server.address() as AddressInfo).port;
  cleanups.push(
    () =>
      new Promise<void>((r) => {
        for (const c of state.live) c.end();
        server.close(() => r());
      }),
  );
  return state;
}

/** An agent holding `keys`; signing with any key in `refuse` fails like a cancelled pinentry. */
class ScriptedAgent extends BaseAgent {
  constructor(
    private readonly keys: ParsedKey[],
    private readonly refuse: ParsedKey[],
  ) {
    super();
  }
  getIdentities(cb: (err: Error | undefined, keys?: ParsedKey[]) => void): void {
    cb(undefined, this.keys);
  }
  sign(pub: ParsedKey, data: Buffer, opts: unknown, cb?: (err: Error | undefined, sig?: Buffer) => void): void {
    const done = (typeof opts === "function" ? opts : cb) as (err: Error | undefined, sig?: Buffer) => void;
    if (this.refuse.some((k) => k.getPublicSSH().equals(pub.getPublicSSH()))) {
      done(new Error("agent refused operation"));
      return;
    }
    const own = this.keys.find((k) => k.getPublicSSH().equals(pub.getPublicSSH()));
    done(undefined, own?.sign(data) as Buffer);
  }
}

describe("isRecoverableAuthError", () => {
  it("is true for an agent error and a local signing error, false for ssh2's terminal auth error", () => {
    const e = (message: string, level?: string) => Object.assign(new Error(message), { level });
    expect(isRecoverableAuthError(e("agent refused operation", "agent"))).toBe(true);
    expect(isRecoverableAuthError(e("Failed to connect to agent", "agent"))).toBe(true);
    expect(isRecoverableAuthError(e("Error signing data with key", "client-authentication"))).toBe(true);
    expect(isRecoverableAuthError(e("All configured authentication methods failed", "client-authentication"))).toBe(
      false,
    );
    expect(isRecoverableAuthError(e("Handshake failed", "handshake"))).toBe(false);
    expect(isRecoverableAuthError(e("boom"))).toBe(false);
    expect(isRecoverableAuthError(null)).toBe(false);
    expect(isRecoverableAuthError("agent")).toBe(false);
  });
});

describe("connectViaProxyCommand waits past a recoverable agent error", () => {
  it("goes on to the next agent key and resolves, keeping the relay alive", async () => {
    const server = await sshServer([KEY_1, KEY_2]);
    const { command, pidFile } = bridge(server.port);
    const agent = new ScriptedAgent([KEY_1, KEY_2], [KEY_1]);
    const outcome = await within(
      connectViaProxyCommand({ host: "127.0.0.1", port: server.port, username: "u", agent }, command),
      8000,
    );
    if (outcome === "pending") throw new Error("pending");
    if (!outcome.ok) throw new Error(`rejected: ${outcome.err.message}`);
    const client: Client = outcome.value;
    cleanups.push(() => void client.end());
    expect(server.authenticated).toBe(1);
    // The relay carries the live connection: it must not have been killed by the agent error.
    expect(await waitFor(() => existsSync(pidFile))).toBe(true);
    const pid = readPid(pidFile);
    expect(isAlive(pid)).toBe(true);
    expect((await exec(client, "true")).stdout.trim()).toBe("ok");
    client.end();
    expect(await waitFor(() => !isAlive(pid))).toBe(true);
  });

  it("rejects with the agent's own error when no key is left, and leaves nothing open", async () => {
    const server = await sshServer([KEY_1]);
    const { command, pidFile } = bridge(server.port);
    const agent = new ScriptedAgent([KEY_1], [KEY_1]);
    const outcome = await within(
      connectViaProxyCommand({ host: "127.0.0.1", port: server.port, username: "u", agent }, command),
      8000,
    );
    if (outcome === "pending" || outcome.ok) throw new Error("expected a rejection");
    // The specific cause, not ssh2's generic "All configured authentication methods failed".
    expect(outcome.err.message).toBe("agent refused operation");
    expect(outcome.err.level).toBe("agent");
    expect(isProxyCommandError(outcome.err)).toBe(false);
    expect(classifySshFailure(outcome.err)).toBe("auth");
    expect(server.authenticated).toBe(0);
    expect(await waitFor(() => server.live.size === 0)).toBe(true);
    expect(await waitFor(() => existsSync(pidFile))).toBe(true);
    const pid = readPid(pidFile);
    expect(await waitFor(() => !isAlive(pid))).toBe(true);
  });
});
