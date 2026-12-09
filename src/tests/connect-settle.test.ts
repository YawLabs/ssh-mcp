import { rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { createServer, type Server as NetServer, type Socket } from "node:net";
import { BaseAgent, type Connection, type ParsedKey, Server, utils } from "ssh2";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// When does a dial SETTLE? Against REAL in-process ssh2 servers.
//
// connectRaw and connectWithProxy's tunnel promise used to listen for `ready` and
// `error` only, and rejected on the FIRST error. Two ssh2 behaviors break that:
//
//   1. A server that sends its identification line and then closes (a crashed sshd, a
//      relay losing its backend, a bastion dropping the forwarded channel) makes ssh2
//      emit `close` with NO error -- "Connection lost before handshake" fires only
//      before the banner -- and ssh2 clears its own readyTimeout on close. Nothing
//      settled the promise: the tool call, and the pool's dial slot, hung for ever.
//   2. An agent key that fails to sign (a FIDO key nobody touched, a cancelled
//      pinentry) is a RECOVERABLE error: ssh2 emits it with level "agent" and goes on
//      to the next key. Rejecting on it reported an auth failure for a connection ssh2
//      then completed -- and left that authenticated Client open with no owner.
//
// `ssh -G` is faked (it fails, as with no ssh client) and HOME is an empty temp dir, so
// nothing on the developer's machine reroutes a dial or offers a key.
// ---------------------------------------------------------------------------

vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({ ...actual, runArgs: () => ({ stdout: "", ok: false }) });
});
const fakeHome = vi.hoisted(() => ({ path: "" }));
vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  const { mkdtempSync } = await import("node:fs");
  const { join } = await import("node:path");
  fakeHome.path = mkdtempSync(join(actual.tmpdir(), "ssh-mcp-connect-settle-home-"));
  const homedir = () => fakeHome.path;
  return { ...actual, default: { ...actual, homedir }, homedir };
});
afterAll(() => {
  if (fakeHome.path) rmSync(fakeHome.path, { recursive: true, force: true });
});

const { classifySshFailure, clearSshConfigCache, connectRaw, connectWithProxy, exec } = await import("../ssh.js");
const { ConnectionPool } = await import("../pool.js");
type ResolvedConfig = import("../ssh.js").ResolvedConfig;

const HOST_KEY = ed25519KeyPair().private;
const parsed = (pem: string) => utils.parseKey(pem) as ParsedKey;
const KEY_1 = parsed(ed25519KeyPair().private);
const KEY_2 = parsed(ed25519KeyPair().private);

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});
beforeEach(() => {
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
  vi.stubEnv("SSH_AUTH_SOCK", "");
  clearSshConfigCache();
  return () => vi.unstubAllEnvs();
});

/** Settles `p` or reports "pending" after `ms`. */
function within<T>(p: Promise<T>, ms: number): Promise<{ ok: true; value: T } | { ok: false; err: any } | "pending"> {
  return Promise.race([
    p.then(
      (value) => ({ ok: true as const, value }),
      (err) => ({ ok: false as const, err }),
    ),
    new Promise<"pending">((r) => setTimeout(() => r("pending"), ms)),
  ]);
}

/** Writes an SSH identification line, then closes 100 ms later: banner, then FIN. */
async function bannerThenClose(): Promise<{ port: number }> {
  const sockets = new Set<Socket>();
  const server: NetServer = createServer((sock) => {
    sockets.add(sock);
    sock.on("error", () => {});
    sock.write("SSH-2.0-OpenSSH_9.0\r\n");
    setTimeout(() => sock.destroy(), 100);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  cleanups.push(
    () =>
      new Promise<void>((r) => {
        for (const s of sockets) s.destroy();
        server.close(() => r());
      }),
  );
  return { port: (server.address() as AddressInfo).port };
}

interface SshServer {
  port: number;
  /** Sessions that completed authentication. */
  authenticated: number;
  /** Server-side connections still open. */
  live: Set<Connection>;
}

/** An ssh2 server that accepts any publickey in `authorized`, and an exec answering `ok`
 * (or dying of `signal`). With `forward`, it honours direct-tcpip like a bastion. */
async function sshServer(
  opts: { authorized?: ParsedKey[]; acceptAll?: boolean; forward?: boolean; signal?: string } = {},
): Promise<SshServer> {
  const allowed = (opts.authorized ?? []).map((k) => k.getPublicSSH().toString("base64"));
  const state: SshServer = { port: 0, authenticated: 0, live: new Set() };
  const server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
    state.live.add(client);
    client.on("close", () => state.live.delete(client));
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      if (opts.acceptAll) return ctx.accept();
      if (ctx.method === "publickey" && allowed.includes(ctx.key.data.toString("base64"))) return ctx.accept();
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      state.authenticated++;
      client.on("session", (accept) => {
        accept().on("exec", (acceptExec) => {
          const stream = acceptExec();
          if (opts.signal) {
            stream.exit(opts.signal, false, "");
          } else {
            stream.write("ok\n");
            stream.exit(0);
          }
          stream.end();
        });
      });
      if (opts.forward) {
        client.on("tcpip", async (accept, reject, info) => {
          const net = await import("node:net");
          const socket = net.connect(info.destPort, info.destIP, () => {
            const channel = accept();
            socket.pipe(channel).pipe(socket);
            channel.on("close", () => socket.destroy());
          });
          socket.on("error", () => reject());
        });
      }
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
  sign(pub: ParsedKey, data: Buffer, _opts: unknown, cb?: (err: Error | undefined, sig?: Buffer) => void): void {
    const done = (typeof _opts === "function" ? _opts : cb) as (err: Error | undefined, sig?: Buffer) => void;
    if (this.refuse.some((k) => k.getPublicSSH().equals(pub.getPublicSSH()))) {
      done(new Error("agent refused operation"));
      return;
    }
    const own = this.keys.find((k) => k.getPublicSSH().equals(pub.getPublicSSH()));
    done(undefined, own?.sign(data) as Buffer);
  }
}

async function waitFor(cond: () => boolean, ms = 3000): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) return false;
    await new Promise((r) => setTimeout(r, 10));
  }
  return true;
}

// ---------------------------------------------------------------- banner, then close

describe("a server that closes after its banner, before the handshake completes", () => {
  it("connectRaw rejects instead of hanging, as a network failure", async () => {
    const { port } = await bannerThenClose();
    const outcome = await within(connectRaw({ host: "127.0.0.1", port, username: "u", password: "p" }), 4000);
    expect(outcome).not.toBe("pending");
    if (outcome === "pending" || outcome.ok) throw new Error("expected a rejection");
    expect(outcome.err.message).toBe("Connection closed before the SSH handshake completed");
    expect(classifySshFailure(outcome.err)).toBe("network");
  });

  it("ConnectionPool.acquire rejects too, freeing its dial slot", async () => {
    const { port } = await bannerThenClose();
    const pool = new ConnectionPool();
    cleanups.push(() => pool.drain());
    const outcome = await within(pool.acquire({ host: "127.0.0.1", port, password: "p" }), 6000);
    expect(outcome).not.toBe("pending");
    if (outcome === "pending" || outcome.ok) throw new Error("expected a rejection");
    expect(String(outcome.err.message)).toContain("Connection closed before the SSH handshake completed");
    expect(pool.size).toBe(0);
  });

  it("the ProxyJump tunnel rejects and releases its hop when the TARGET closes after its banner", async () => {
    const bastion = await sshServer({ acceptAll: true, forward: true });
    const { port } = await bannerThenClose();
    const hop = await connectRaw({ host: "127.0.0.1", port: bastion.port, username: "u", password: "p" });
    cleanups.push(() => void hop.end());
    let released = 0;
    const resolved: ResolvedConfig = {
      connectConfig: { host: "127.0.0.1", port, username: "u", password: "p" },
      proxyJump: "bastion.test",
    };
    const dial = connectWithProxy(resolved, new Set(), {
      acquire: async () => hop,
      release: () => {
        released++;
      },
    });
    const outcome = await within(dial, 4000);
    expect(outcome).not.toBe("pending");
    if (outcome === "pending" || outcome.ok) throw new Error("expected a rejection");
    expect(outcome.err.message).toBe("Connection closed before the SSH handshake completed");
    expect(released).toBe(1);
  });
});

// ---------------------------------------------------------------- recoverable auth errors

describe("an agent key that fails to sign is not the end of authentication", () => {
  it("connectRaw goes on to the next agent key and resolves, as OpenSSH does", async () => {
    const server = await sshServer({ authorized: [KEY_1, KEY_2] });
    const agent = new ScriptedAgent([KEY_1, KEY_2], [KEY_1]);
    const outcome = await within(connectRaw({ host: "127.0.0.1", port: server.port, username: "u", agent }), 4000);
    expect(outcome).not.toBe("pending");
    if (outcome === "pending") throw new Error("pending");
    if (!outcome.ok) throw new Error(`rejected: ${outcome.err.message}`);
    expect((await exec(outcome.value, "true")).stdout.trim()).toBe("ok");
    outcome.value.end();
    expect(server.authenticated).toBe(1);
  });

  it("rejects with the agent's own error when no key is left, and leaves nothing open", async () => {
    const server = await sshServer({ authorized: [KEY_1] });
    const agent = new ScriptedAgent([KEY_1], [KEY_1]);
    const outcome = await within(connectRaw({ host: "127.0.0.1", port: server.port, username: "u", agent }), 4000);
    if (outcome === "pending" || outcome.ok) throw new Error("expected a rejection");
    // The specific cause, not ssh2's generic "All configured authentication methods failed".
    expect(outcome.err.message).toBe("agent refused operation");
    expect(outcome.err.level).toBe("agent");
    expect(classifySshFailure(outcome.err)).toBe("auth");
    expect(await waitFor(() => server.live.size === 0)).toBe(true);
    expect(server.authenticated).toBe(0);
  });

  it("the ProxyJump tunnel also waits past a recoverable agent error and keeps its hop", async () => {
    const bastion = await sshServer({ acceptAll: true, forward: true });
    const target = await sshServer({ authorized: [KEY_1, KEY_2] });
    const hop = await connectRaw({ host: "127.0.0.1", port: bastion.port, username: "u", password: "p" });
    cleanups.push(() => void hop.end());
    let released = 0;
    const resolved: ResolvedConfig = {
      connectConfig: {
        host: "127.0.0.1",
        port: target.port,
        username: "u",
        agent: new ScriptedAgent([KEY_1, KEY_2], [KEY_1]),
      },
      proxyJump: "bastion.test",
    };
    const outcome = await within(
      connectWithProxy(resolved, new Set(), {
        acquire: async () => hop,
        release: () => {
          released++;
        },
      }),
      4000,
    );
    if (outcome === "pending") throw new Error("pending");
    if (!outcome.ok) throw new Error(`rejected: ${outcome.err.message}`);
    expect(target.authenticated).toBe(1);
    expect(released).toBe(0); // the target still rides on it
    outcome.value.end();
    expect(await waitFor(() => released === 1)).toBe(true);
  });
});

// ---------------------------------------------------------------- exit signals

describe("ExecResult.signal against real ssh2", () => {
  it("carries ssh2's SIG-prefixed name (SIGTERM), not the bare wire name", async () => {
    const server = await sshServer({ acceptAll: true, signal: "TERM" });
    const client = await connectRaw({ host: "127.0.0.1", port: server.port, username: "u", password: "p" });
    cleanups.push(() => void client.end());
    const result = await exec(client, "sleep 100");
    expect(result.signal).toBe("SIGTERM");
    expect(result.code).toBe(-1);
  });
});
