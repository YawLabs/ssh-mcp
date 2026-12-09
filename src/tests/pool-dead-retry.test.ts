import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { Client, type Connection, Server, utils } from "ssh2";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519KeyPair } from "./helpers/keys.js";

// Dead-connection retry in ConnectionPool.withConnection. Only connectWithProxy is mocked:
// resolveConfig, exec(), the SFTP helpers and enhanceSshError run for real, so the
// "pre-channel" tagging these tests depend on is the production tagging, not a stand-in.
vi.mock("../ssh.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ssh.js")>();
  return { ...actual, connectWithProxy: vi.fn() };
});

import { multiExec } from "../ops.js";
import { ConnectionPool } from "../pool.js";
import { connectWithProxy, exec, makeDir } from "../ssh.js";

const mockedConnect = vi.mocked(connectWithProxy);

type ExecBehaviour =
  | { kind: "ok"; stdout?: string }
  /** client.exec() calls back with this error: the session channel never opened. */
  | { kind: "open-fail"; err: Error }
  /** client.exec() throws synchronously, as ssh2 does on a dead socket ("Not connected"). */
  | { kind: "throw"; err: Error }
  /** The channel opened and then errored: the command may have run. */
  | { kind: "stream-error"; err: Error };

interface FakeClient extends EventEmitter {
  exec: (cmd: string, cb: (err: Error | undefined, stream?: unknown) => void) => void;
  sftp: (cb: (err: Error | undefined, sftp?: unknown) => void) => void;
  end: () => void;
  ended: boolean;
  commands: string[];
  mkdirs: string[];
  behave: ExecBehaviour;
  sftpOpenError?: Error;
}

function fakeClient(behave: ExecBehaviour = { kind: "ok" }): FakeClient {
  const c = new EventEmitter() as FakeClient;
  c.ended = false;
  c.commands = [];
  c.mkdirs = [];
  c.behave = behave;
  c.end = () => {
    c.ended = true;
  };
  c.exec = (cmd, cb) => {
    const b = c.behave;
    if (b.kind === "throw") throw b.err;
    c.commands.push(cmd);
    if (b.kind === "open-fail") {
      queueMicrotask(() => cb(b.err));
      return;
    }
    const stream = new EventEmitter() as EventEmitter & { stderr: EventEmitter; close: () => void; signal: () => void };
    stream.stderr = new EventEmitter();
    stream.close = () => {};
    stream.signal = () => {};
    cb(undefined, stream);
    queueMicrotask(() => {
      if (b.kind === "stream-error") {
        stream.emit("error", b.err);
        return;
      }
      if (b.stdout) stream.emit("data", Buffer.from(b.stdout));
      stream.emit("close", 0);
    });
  };
  c.sftp = (cb) => {
    if (c.sftpOpenError) {
      const err = c.sftpOpenError;
      queueMicrotask(() => cb(err));
      return;
    }
    const sftp = {
      mkdir: (p: string, done: (err?: Error) => void) => {
        c.mkdirs.push(p);
        queueMicrotask(() => done());
      },
      end: () => {},
    };
    queueMicrotask(() => cb(undefined, sftp));
  };
  return c;
}

// ---------------------------------------------------------------------------
// The errors the fakes replay are NOT hand-written: beforeAll drives a real ssh2 Client
// against an in-process ssh2 Server that refuses / abandons the channel in each way, and
// records exactly what ssh2 hands the exec()/sftp() callback. A hand-written message once
// let this suite pass while production never matched: the test injected "Unable to start
// subsystem" but ssh2 1.17's reqSubsystem builds "Unable to start subsystem: sftp".
// "Channel is not open" is the one shape a live server cannot provoke (reqExec/
// reqSubsystem run synchronously inside the open confirmation, so the channel is always
// still open there); it is pinned against ssh2's own source text instead.
// ---------------------------------------------------------------------------

/**
 * How the server treats a connection, fixed when it CONNECTS (so a pooled client keeps its
 * behaviour while later dials get another). "reject-subsystem" still runs exec, so a client
 * can be warmed into the pool on it; "reject-exec" still serves sftp MKDIR, for the same
 * reason; "serve" runs exec and serves sftp MKDIR.
 */
type Refusal = "reject-session" | "reject-exec" | "reject-subsystem" | "ignore-session" | "serve";

interface RealErrors {
  /** client.exec() on an ended client: thrown synchronously. */
  notConnected: Error;
  /** The server answers the session open with CHANNEL_OPEN_FAILURE. */
  channelOpenFailure: Error;
  /** The session open is pending when the transport closes (exec). */
  noResponseExec: Error;
  /** The session open is pending when the transport closes (sftp). */
  noResponseSftp: Error;
  /** The server refuses the sftp subsystem request on an open channel. */
  subsystemRefused: Error;
  /** The server refuses the exec request on an open channel (must NOT be retried). */
  execRefused: Error;
}

const HOST_KEY = ed25519KeyPair().private;

interface RefusingServer {
  port: number;
  mode: { v: Refusal };
  /** Paths MKDIR'd over sftp, with the mode of the connection that served each. */
  mkdirs: string[];
  close: () => Promise<void>;
}

function startRefusingServer(): Promise<RefusingServer> {
  const mode = { v: "reject-session" as Refusal };
  const mkdirs: string[] = [];
  const live = new Set<Connection>();
  const server = new Server({ hostKeys: [HOST_KEY] }, (conn) => {
    const connMode = mode.v;
    live.add(conn);
    conn.on("close", () => live.delete(conn));
    conn.on("error", () => {});
    conn.on("authentication", (ctx) => ctx.accept());
    conn.on("ready", () => {
      conn.on("session", (accept, reject) => {
        if (connMode === "reject-session") return reject();
        if (connMode === "ignore-session") {
          // Never answer the open; drop the transport so the pending open is failed locally.
          setImmediate(() => conn.end());
          return;
        }
        const session = accept();
        session.on("exec", (acc, rej) => {
          if (connMode === "reject-exec") return rej();
          const stream = acc();
          stream.exit(0);
          stream.end();
        });
        session.on("sftp", (acc, rej) => {
          if (connMode !== "serve" && connMode !== "reject-exec") return rej();
          const sftp = acc();
          sftp.on("MKDIR", (reqid, path) => {
            mkdirs.push(`${connMode}:${path}`);
            sftp.status(reqid, utils.sftp.STATUS_CODE.OK);
          });
        });
      });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () =>
      resolve({
        port: (server.address() as AddressInfo).port,
        mode,
        mkdirs,
        close: () =>
          new Promise<void>((done) => {
            for (const c of live) c.end();
            server.close(() => done());
          }),
      }),
    );
  });
}

function dialReal(port: number): Promise<Client> {
  return new Promise((resolve, reject) => {
    const c = new Client();
    c.on("ready", () => resolve(c))
      .on("error", reject)
      .connect({ host: "127.0.0.1", port, username: "u", password: "pw" });
  });
}

/** The error ssh2 hands `op`'s callback (or throws) against a server in `refusal` mode. */
async function captureReal(srv: RefusingServer, refusal: Refusal, op: "exec" | "sftp"): Promise<Error> {
  srv.mode.v = refusal;
  const c = await dialReal(srv.port);
  c.on("error", () => {});
  try {
    return await new Promise<Error>((resolve, reject) => {
      const done = (err: Error | undefined) =>
        err ? resolve(err) : reject(new Error(`${op} unexpectedly succeeded under ${refusal}`));
      if (op === "exec") c.exec("true", (err) => done(err));
      else c.sftp((err) => done(err));
    });
  } finally {
    c.end();
  }
}

let real: RealErrors;
let refusingServer: RefusingServer | undefined;

beforeAll(async () => {
  const srv = await startRefusingServer();
  refusingServer = srv;
  const ended = await dialReal(srv.port);
  await new Promise<void>((r) => {
    ended.once("close", () => r());
    ended.end();
  });
  let notConnected: Error | undefined;
  try {
    ended.exec("true", () => {});
  } catch (e) {
    notConnected = e as Error;
  }
  if (!notConnected) throw new Error("exec on an ended ssh2 client did not throw");
  real = {
    notConnected,
    channelOpenFailure: await captureReal(srv, "reject-session", "exec"),
    noResponseExec: await captureReal(srv, "ignore-session", "exec"),
    noResponseSftp: await captureReal(srv, "ignore-session", "sftp"),
    subsystemRefused: await captureReal(srv, "reject-subsystem", "sftp"),
    execRefused: await captureReal(srv, "reject-exec", "exec"),
  };
});

afterAll(async () => {
  await refusingServer?.close();
});

/** A fresh copy of a captured ssh2 error (own props such as `reason` kept), so no tag leaks between tests. */
function replay(e: Error): Error {
  return Object.assign(new Error(e.message), e);
}

/** ssh2's channel-open failure, as captured from a real refusal. */
function channelOpenFailure(): Error {
  return replay(real.channelOpenFailure);
}

/** ssh2 1.17's lib/client.js source, for the one message no live server can provoke. */
const SSH2_CLIENT_SOURCE = readFileSync(
  createRequire(import.meta.url)
    .resolve("ssh2")
    .replace(/index\.js$/, "client.js"),
  "utf8",
);
const CHANNEL_NOT_OPEN = "Channel is not open";

describe("the ssh2 messages the pre-channel tagging relies on (captured live)", () => {
  it("are the exact strings ssh2 produces", () => {
    expect(real.notConnected.message).toBe("Not connected");
    expect(real.channelOpenFailure.message).toMatch(/^\(SSH\) Channel open failure: /);
    expect(real.noResponseExec.message).toBe("No response from server");
    expect(real.noResponseSftp.message).toBe("No response from server");
    expect(real.subsystemRefused.message).toBe("Unable to start subsystem: sftp");
    expect(real.execRefused.message).toBe("Unable to exec");
    // reqExec / reqSubsystem's guard, before the request is written.
    expect(SSH2_CLIENT_SOURCE).toContain(`cb(new Error('${CHANNEL_NOT_OPEN}'));`);
  });
});

const CONFIG = { host: "198.51.100.7", username: "u", port: 22, password: "pw" };

let pool: ConnectionPool;

beforeEach(() => {
  mockedConnect.mockReset();
  pool = new ConnectionPool();
});

afterEach(() => {
  pool.drain();
});

/** The error `p` rejects with; fails the test if it resolves. */
async function rejection(p: Promise<unknown>): Promise<Error> {
  try {
    await p;
  } catch (e: unknown) {
    return e as Error;
  }
  throw new Error("expected a rejection");
}

/** Dials `first`, runs one successful exec so the entry is pooled and idle (reusable). */
async function warm(first: FakeClient): Promise<void> {
  mockedConnect.mockResolvedValueOnce(first as never);
  const r = await pool.withConnection(CONFIG, (c) => exec(c, "warm"));
  expect(r.code).toBe(0);
  expect(pool.connectCount).toBe(1);
}

describe("withConnection: dead pooled connection retry", () => {
  it("a REUSED client whose exec channel fails to open is retired and the call retried once on a fresh dial", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    const fresh = fakeClient({ kind: "ok", stdout: "hello" });
    mockedConnect.mockResolvedValueOnce(fresh as never);

    const r = await pool.withConnection(CONFIG, (c) => exec(c, "uptime"));
    expect(r.stdout).toBe("hello");
    expect(pool.connectCount).toBe(2);
    expect(fresh.commands).toEqual(["uptime"]);
    // The dead client left the pool and was closed once its last holder released it.
    expect(stale.ended).toBe(true);
    expect(pool.size).toBe(1);
    expect(pool.stats).toEqual({ active: 0, idle: 1 });
  });

  it.each([
    ["ssh2's synchronous 'Not connected' throw", { kind: "throw", err: () => replay(real.notConnected) } as const],
    ["a channel open failure", { kind: "open-fail", err: () => channelOpenFailure() } as const],
    ["'Channel is not open'", { kind: "open-fail", err: () => new Error(CHANNEL_NOT_OPEN) } as const],
    // Thunks: it.each's table is built at collection time, before beforeAll captured `real`.
  ])("retries on %s", async (_label, { kind, err }) => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind, err: err() };
    const fresh = fakeClient({ kind: "ok", stdout: "ok" });
    mockedConnect.mockResolvedValueOnce(fresh as never);
    const r = await pool.withConnection(CONFIG, (c) => exec(c, "id"));
    expect(r.stdout).toBe("ok");
    expect(pool.connectCount).toBe(2);
  });

  it("an SFTP subsystem channel that fails to open on a reused client is retried once", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.sftpOpenError = replay(real.noResponseSftp);
    const fresh = fakeClient();
    mockedConnect.mockResolvedValueOnce(fresh as never);
    await pool.withConnection(CONFIG, (c) => makeDir(c, "/tmp/x"));
    expect(fresh.mkdirs).toEqual(["/tmp/x"]);
    expect(stale.mkdirs).toEqual([]);
    expect(pool.connectCount).toBe(2);
  });

  it("an sftp 'Unable to start subsystem' on a reused client is retried (no file op was sent yet)", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.sftpOpenError = replay(real.subsystemRefused);
    const fresh = fakeClient();
    mockedConnect.mockResolvedValueOnce(fresh as never);
    await pool.withConnection(CONFIG, (c) => makeDir(c, "/tmp/y"));
    expect(fresh.mkdirs).toEqual(["/tmp/y"]);
    expect(pool.connectCount).toBe(2);
  });

  // ssh2 1.17 never hands a socket error code to an exec/sftp callback (it goes to the
  // client's 'error' event), so one arriving there is from an unknown path: not retried.
  it("does NOT retry a bare socket error code at the open site", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = {
      kind: "open-fail",
      err: Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" }),
    };
    await expect(pool.withConnection(CONFIG, (c) => exec(c, "id"))).rejects.toThrow("read ECONNRESET");
    expect(pool.connectCount).toBe(1);
  });

  it("an inner withConnection's ops count against the enclosing call (no outer retry after inner work ran)", async () => {
    const stale = fakeClient();
    await warm(stale);
    const fresh = fakeClient();
    mockedConnect.mockResolvedValueOnce(fresh as never);
    await expect(
      pool.withConnection(CONFIG, async (c) => {
        await pool.withConnection(CONFIG, (inner) => exec(inner, "inner-step"));
        stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
        return exec(c, "outer-step");
      }),
    ).rejects.toThrow("No response from server");
    expect(stale.commands).toEqual(["warm", "inner-step", "outer-step"]);
    expect(fresh.commands).toEqual([]);
  });

  it("does NOT retry a failure after the channel opened (the command may have run)", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "stream-error", err: replay(real.noResponseExec) };
    await expect(pool.withConnection(CONFIG, (c) => exec(c, "rm -rf /tmp/once"))).rejects.toThrow(
      "No response from server",
    );
    expect(pool.connectCount).toBe(1);
    expect(mockedConnect).toHaveBeenCalledTimes(1);
  });

  it("does NOT retry 'Unable to exec' (the exec request was sent; the server may have run it)", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "open-fail", err: replay(real.execRefused) };
    await expect(pool.withConnection(CONFIG, (c) => exec(c, "touch /x"))).rejects.toThrow("Unable to exec");
    expect(pool.connectCount).toBe(1);
  });

  it("does NOT retry when an earlier channel op in the same call already ran", async () => {
    const stale = fakeClient();
    await warm(stale);
    const fresh = fakeClient();
    mockedConnect.mockResolvedValueOnce(fresh as never);
    await expect(
      pool.withConnection(CONFIG, async (c) => {
        await exec(c, "step-1");
        stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
        return exec(c, "step-2");
      }),
    ).rejects.toThrow("No response from server");
    expect(stale.commands).toEqual(["warm", "step-1", "step-2"]);
    expect(fresh.commands).toEqual([]);
    expect(pool.connectCount).toBe(1);
  });

  it("does NOT retry on a FRESH dial, and the failure carries diagnostics", async () => {
    const dead = fakeClient({ kind: "open-fail", err: channelOpenFailure() });
    mockedConnect.mockResolvedValueOnce(dead as never);
    const err = await rejection(pool.withConnection(CONFIG, (c) => exec(c, "uptime")));
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toMatch(/^\(SSH\) Channel open failure: /);
    expect(err.message).toContain("SSH Diagnostics:");
    expect(pool.connectCount).toBe(1);
    expect(mockedConnect).toHaveBeenCalledTimes(1);
  });

  it("the retry's own failure surfaces once, with diagnostics, and is not retried again", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    const alsoDead = fakeClient({ kind: "open-fail", err: channelOpenFailure() });
    mockedConnect.mockResolvedValueOnce(alsoDead as never);
    const err = await rejection(pool.withConnection(CONFIG, (c) => exec(c, "uptime")));
    expect(err.message).toMatch(/^\(SSH\) Channel open failure/);
    expect(err.message).toContain("SSH Diagnostics:");
    expect(mockedConnect).toHaveBeenCalledTimes(2);
    expect(pool.connectCount).toBe(2);
  });

  it("a failed redial surfaces the acquire's diagnosed error", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    mockedConnect.mockRejectedValueOnce(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }));
    const err = await rejection(pool.withConnection(CONFIG, (c) => exec(c, "uptime")));
    expect(err.message).toMatch(/^connect ECONNREFUSED/);
    expect(mockedConnect).toHaveBeenCalledTimes(2);
  });

  it("a retired client still held by another caller is not closed under it", async () => {
    const shared = fakeClient();
    await warm(shared);
    // Another holder keeps the connection checked out across the failing call.
    const held = await pool.acquire(CONFIG);
    expect(held).toBe(shared);
    shared.behave = { kind: "open-fail", err: channelOpenFailure() };
    const fresh = fakeClient({ kind: "ok", stdout: "fresh" });
    mockedConnect.mockResolvedValueOnce(fresh as never);
    const r = await pool.withConnection(CONFIG, (c) => exec(c, "uptime"));
    expect(r.stdout).toBe("fresh");
    expect(shared.ended).toBe(false);
    pool.release(held);
    expect(shared.ended).toBe(true);
    // The fresh connection is the one now pooled for the key.
    expect(await pool.acquire(CONFIG)).toBe(fresh);
  });

  // The usual way a dead pooled connection is met: an agent fires several ssh_exec calls at
  // a host after an idle spell, all land on the same stale client, and every one of their
  // channel opens fails. None of them reached the remote, so each must get its retry. The
  // first-open rule used to count opens per CLIENT, so every concurrent holder's open bumped
  // the shared count and only the caller that started last saw "exactly one".
  it("retries EVERY concurrent caller whose first open failed on the same dead client", async () => {
    const stale = fakeClient();
    await warm(stale);
    stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    // The three retries join one in-flight redial (same key), so a single fresh client.
    mockedConnect.mockResolvedValue(fakeClient({ kind: "ok", stdout: "ok" }) as never);
    const results = await Promise.allSettled(
      [1, 2, 3].map((n) => pool.withConnection(CONFIG, (c) => exec(c, `c${n}`))),
    );
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "fulfilled", "fulfilled"]);
    expect(stale.commands.slice(1).sort()).toEqual(["c1", "c2", "c3"]);
    // One redial, not three: the warm dial plus the shared retry dial. mockResolvedValue
    // hands every dial the SAME client, so the statuses above would hold for three dials too.
    expect(mockedConnect).toHaveBeenCalledTimes(2);
    expect(pool.connectCount).toBe(2);
  });

  it("a concurrent caller's earlier op does not count against another caller, and vice versa", async () => {
    // Caller A runs step-1 and THEN fails to open step-2: not retryable (step-1 ran). Caller B,
    // overlapping it on the same client, fails its FIRST open: retryable. Per-call counting
    // must keep both verdicts apart.
    const stale = fakeClient();
    await warm(stale);
    const fresh = fakeClient({ kind: "ok", stdout: "fresh" });
    mockedConnect.mockResolvedValueOnce(fresh as never);
    let releaseA!: () => void;
    const gate = new Promise<void>((r) => {
      releaseA = r;
    });
    const a = pool.withConnection(CONFIG, async (c) => {
      await exec(c, "a-step-1");
      await gate;
      return exec(c, "a-step-2");
    });
    // Let A's step-1 finish before the connection "dies".
    await vi.waitFor(() => expect(stale.commands).toContain("a-step-1"));
    stale.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    const b = pool.withConnection(CONFIG, (c) => exec(c, "b-only"));
    const bResult = await b;
    releaseA();
    const aErr = await rejection(a);
    expect(bResult.stdout).toBe("fresh");
    expect(aErr.message).toMatch(/^No response from server/);
    expect(fresh.commands).toEqual(["b-only"]);
  });

  it("does not retry a non-SSH error thrown by the callback", async () => {
    const stale = fakeClient();
    await warm(stale);
    await expect(
      pool.withConnection(CONFIG, async () => {
        throw new Error("Not connected");
      }),
    ).rejects.toThrow("Not connected");
    expect(pool.connectCount).toBe(1);
  });
});

describe("multiExec: per-host dead-connection retry", () => {
  it("retries only the host whose pooled connection died, once", async () => {
    const hosts = [
      { host: "a.example", username: "u", password: "pw" },
      { host: "b.example", username: "u", password: "pw" },
      { host: "c.example", username: "u", password: "pw" },
    ];
    const a = fakeClient({ kind: "ok", stdout: "a1" });
    const b = fakeClient({ kind: "ok", stdout: "b1" });
    const c = fakeClient({ kind: "ok", stdout: "c1" });
    const byHost = new Map<string, FakeClient>([
      ["a.example", a],
      ["b.example", b],
      ["c.example", c],
    ]);
    mockedConnect.mockImplementation(async (resolved) => {
      const host = resolved.connectConfig.host as string;
      const client = byHost.get(host);
      if (!client) throw new Error(`unexpected dial to ${host}`);
      return client as never;
    });
    const first = await multiExec(pool, hosts, "uptime", 5_000);
    expect(first.map((r) => r.stdout)).toEqual(["a1", "b1", "c1"]);
    expect(pool.connectCount).toBe(3);

    // a: dead, redial works. b: alive. c: dead, and the redial's channel fails too.
    a.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    c.behave = { kind: "open-fail", err: replay(real.noResponseExec) };
    byHost.set("a.example", fakeClient({ kind: "ok", stdout: "a2" }));
    byHost.set("c.example", fakeClient({ kind: "open-fail", err: channelOpenFailure() }));
    b.behave = { kind: "ok", stdout: "b2" };

    const second = await multiExec(pool, hosts, "uptime", 5_000);
    expect(second[0]).toMatchObject({ host: "a.example", stdout: "a2", code: 0 });
    expect(second[0].error).toBeUndefined();
    expect(second[1]).toMatchObject({ host: "b.example", stdout: "b2", code: 0 });
    expect(second[2].host).toBe("c.example");
    expect(second[2].error).toMatch(/^\(SSH\) Channel open failure/);
    expect(second[2].error).toContain("SSH Diagnostics:");
    // One redial each for a and c; none for b.
    expect(pool.connectCount).toBe(5);
    expect(b.commands).toEqual(["uptime", "uptime"]);
  });
});

// No fakes at all: a real ssh2 Client through the real pool, against a server that refuses
// the sftp subsystem on the pooled connection and serves it on the redial. Before the
// SUBSYSTEM_REFUSED constant matched ssh2's actual "Unable to start subsystem: sftp",
// this surfaced the refusal instead of retrying.
describe("against a real ssh2 client and server", () => {
  it("a refused sftp subsystem on a reused connection is retried on a fresh dial", async () => {
    const srv = refusingServer as RefusingServer;
    srv.mkdirs.length = 0;
    mockedConnect.mockImplementation(() => dialReal(srv.port) as never);
    srv.mode.v = "reject-subsystem";
    const r = await pool.withConnection(CONFIG, (c) => exec(c, "warm"));
    expect(r.code).toBe(0);
    srv.mode.v = "serve";
    await pool.withConnection(CONFIG, (c) => makeDir(c, "/tmp/real"));
    expect(srv.mkdirs).toEqual(["serve:/tmp/real"]);
    expect(pool.connectCount).toBe(2);
  });

  it("a refused exec request ('Unable to exec') on a reused connection is NOT retried", async () => {
    const srv = refusingServer as RefusingServer;
    srv.mkdirs.length = 0;
    mockedConnect.mockImplementation(() => dialReal(srv.port) as never);
    // Warmed over sftp on a connection that serves sftp but refuses every exec request.
    srv.mode.v = "reject-exec";
    await pool.withConnection(CONFIG, (c) => makeDir(c, "/tmp/warm"));
    expect(srv.mkdirs).toEqual(["reject-exec:/tmp/warm"]);
    srv.mode.v = "serve";
    await expect(pool.withConnection(CONFIG, (c) => exec(c, "touch /x"))).rejects.toThrow(/^Unable to exec/);
    expect(pool.connectCount).toBe(1);
  });
});
