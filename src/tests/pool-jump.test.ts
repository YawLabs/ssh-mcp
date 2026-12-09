import { rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { type Connection, Server } from "ssh2";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// Pooled ProxyJump hops, against REAL in-process ssh2 servers.
//
// A hop used to be dialed privately inside connectWithProxy for every target: N targets
// behind one bastion meant N bastion logins and 2N sockets, none of the hop sockets counted
// against SSH_MCP_MAX_POOL_SIZE. The pool now owns hop connections too -- keyed like any
// entry (resolved auth material + the hop's own upstream route), refcounted by the targets
// riding on them, counted toward the cap -- and these tests pin that from the outside: the
// bastion server counts the SSH sessions it actually accepted.
//
// Routing comes from a faked `ssh -G` (runArgs is the only subprocess resolveConfig
// spawns), so the target AND its hop are resolved by the real resolveConfig exactly as a
// ~/.ssh/config with `ProxyJump` would drive them. Every other runArgs call (known_hosts
// lookups) reports "unavailable", and the home dir is an empty temp dir, so nothing on the
// developer's machine can reroute or reject a hop.
// ---------------------------------------------------------------------------

const sshG = vi.hoisted(() => ({ table: new Map<string, string>() }));
vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    runArgs: (cmd: string, args: string[]) => {
      if (cmd === "ssh" && args[0] === "-G") {
        const out = sshG.table.get(args[args.length - 1]);
        return out === undefined ? { stdout: "", ok: false } : { stdout: out, ok: true };
      }
      return { stdout: "", ok: false };
    },
  });
});
const fakeHome = vi.hoisted(() => ({ path: "" }));
vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  const { mkdtempSync } = await import("node:fs");
  const { join: pjoin } = await import("node:path");
  fakeHome.path = mkdtempSync(pjoin(actual.tmpdir(), "ssh-mcp-pool-jump-home-"));
  const home = fakeHome.path;
  const homedir = () => home;
  return { ...actual, default: { ...actual, homedir }, homedir };
});
afterAll(() => {
  if (fakeHome.path) rmSync(fakeHome.path, { recursive: true, force: true });
});

import { multiExec } from "../ops.js";
import { ConnectionPool, isPoolFullError } from "../pool.js";
import { clearSshConfigCache, exec } from "../ssh.js";

const HOST_KEY = ed25519KeyPair().private;

interface TestServer {
  port: number;
  /** SSH sessions that completed the handshake on this server. */
  readonly sessions: number;
  /** Server-side connections still open. */
  live: Set<Connection>;
  close: () => Promise<void>;
}

function listen(server: Server, state: { sessions: number; live: Set<Connection> }): Promise<TestServer> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: (server.address() as AddressInfo).port,
        get sessions() {
          return state.sessions;
        },
        live: state.live,
        close: () =>
          new Promise((done) => {
            for (const c of state.live) c.end();
            server.close(() => done());
          }),
      });
    });
  });
}

/** Answers `exec` with `banner`, so a result proves which host ran it. */
function startEchoServer(banner: string, opts: { rejectAuth?: boolean } = {}): Promise<TestServer> {
  const state = { sessions: 0, live: new Set<Connection>() };
  const server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
    state.live.add(client);
    client.on("close", () => state.live.delete(client));
    client.on("error", () => {});
    client.on("authentication", (ctx) => (opts.rejectAuth ? ctx.reject([]) : ctx.accept()));
    client.on("ready", () => {
      state.sessions++;
      client.on("session", (accept) => {
        accept().on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write(`${banner}\n`);
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  return listen(server, state);
}

/** Honours direct-tcpip with a real TCP socket, as OpenSSH does for a ProxyJump hop. */
function startBastion(): Promise<TestServer> {
  const state = { sessions: 0, live: new Set<Connection>() };
  const server = new Server({ hostKeys: [HOST_KEY] }, (client) => {
    state.live.add(client);
    client.on("close", () => state.live.delete(client));
    client.on("error", () => {});
    client.on("authentication", (ctx) => ctx.accept());
    client.on("ready", () => {
      state.sessions++;
      client.on("tcpip", async (accept, reject, info) => {
        const net = await import("node:net");
        const socket = net.connect(info.destPort, info.destIP, () => {
          const channel = accept();
          socket.pipe(channel).pipe(socket);
          // A dead bastion must take its forwarded channels with it, like a real sshd.
          client.on("close", () => socket.destroy());
        });
        socket.on("error", () => reject());
      });
    });
  });
  return listen(server, state);
}

/** `ssh -G` output for an alias that maps to 127.0.0.1:<port>. */
function sshGOutput(port: number, extra: string[] = []): string {
  return ["hostname 127.0.0.1", "user tester", `port ${port}`, ...extra].join("\n");
}

async function waitFor(cond: () => boolean, ms = 5000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const servers: TestServer[] = [];
let pool: ConnectionPool | undefined;

beforeEach(() => {
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
  vi.stubEnv("SSH_AUTH_SOCK", "");
  sshG.table.clear();
  clearSshConfigCache();
});
afterEach(async () => {
  pool?.drain();
  pool = undefined;
  await Promise.all(servers.splice(0).map((s) => s.close()));
  vi.unstubAllEnvs();
});

async function topology() {
  const bastion = await startBastion();
  const t1 = await startEchoServer("i-am-t1");
  const t2 = await startEchoServer("i-am-t2");
  const direct = await startEchoServer("i-am-direct");
  servers.push(bastion, t1, t2, direct);
  sshG.table.set("bastion.test", sshGOutput(bastion.port));
  sshG.table.set("t1.test", sshGOutput(t1.port, ["proxyjump bastion.test"]));
  sshG.table.set("t2.test", sshGOutput(t2.port, ["proxyjump bastion.test"]));
  sshG.table.set("direct.test", sshGOutput(direct.port));
  return { bastion, t1, t2, direct };
}

// Explicit password: the TARGET's credentials are fixed and identical across calls, so
// any difference between pool entries below comes from the hop, never from the target.
const target = (host: string) => ({ host, password: "irrelevant" });

describe("ConnectionPool -- pooled ProxyJump hops", () => {
  it("two targets behind one bastion, dialed at the same time, share ONE bastion login", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();

    const [c1, c2] = await Promise.all([pool.acquire(target("t1.test")), pool.acquire(target("t2.test"))]);
    expect((await exec(c1, "hostname")).stdout.trim()).toBe("i-am-t1");
    expect((await exec(c2, "hostname")).stdout.trim()).toBe("i-am-t2");

    // One bastion session, not one per target.
    expect(bastion.sessions).toBe(1);
    // Two targets plus the shared hop entry.
    expect(pool.size).toBe(3);
    expect(pool.connectCount).toBe(3);
    pool.release(c1);
    pool.release(c2);
  });

  it("a later target reuses the pooled bastion instead of logging in again", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();

    const c1 = await pool.acquire(target("t1.test"));
    const c2 = await pool.acquire(target("t2.test"));
    expect(bastion.sessions).toBe(1);
    pool.release(c1);
    pool.release(c2);
  });

  it("counts hop connections toward the cap: cap 2 with one target behind one bastion is full", async () => {
    await topology();
    pool = new ConnectionPool({ maxPoolSize: 2 });

    const held = await pool.acquire(target("t1.test"));
    expect(pool.size).toBe(2);
    // The target is held and the hop is held BY the target, so nothing is evictable.
    const err = await pool.acquire(target("direct.test")).catch((e: unknown) => e);
    expect(isPoolFullError(err)).toBe(true);
    pool.release(held);
  });

  it("a target closing keeps the bastion up for its sibling", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();

    const c1 = await pool.acquire(target("t1.test"));
    const c2 = await pool.acquire(target("t2.test"));
    const bastionSocketsBefore = bastion.live.size;
    expect(bastionSocketsBefore).toBe(1);

    pool.release(c1);
    c1.end();
    await waitFor(() => pool?.size === 2);

    // The sibling still runs over the same bastion connection.
    expect((await exec(c2, "hostname")).stdout.trim()).toBe("i-am-t2");
    expect(bastion.live.size).toBe(1);
    expect(bastion.sessions).toBe(1);
    pool.release(c2);
  });

  it("the hop goes idle (and becomes evictable) only once its last target is gone", async () => {
    await topology();
    pool = new ConnectionPool();

    const c1 = await pool.acquire(target("t1.test"));
    // Target active, hop active (held by the target).
    expect(pool.stats).toEqual({ active: 2, idle: 0 });
    pool.release(c1);
    // The target is idle; the hop is still held by the (idle but open) target connection.
    expect(pool.stats).toEqual({ active: 1, idle: 1 });
    c1.end();
    await waitFor(() => pool?.size === 1);
    expect(pool.stats).toEqual({ active: 0, idle: 1 });
  });

  it("a dead bastion takes its dependent targets out of the pool", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();

    const c1 = await pool.acquire(target("t1.test"));
    const c2 = await pool.acquire(target("t2.test"));
    pool.release(c1);
    pool.release(c2);
    expect(pool.size).toBe(3);

    // The hop entry is the one that is neither target. Its first death event reaches the
    // pool's own listener first (registered at dial time), so this listener sees the pool
    // as the hop's death left it: the targets must be gone IN THE SAME TICK, not whenever
    // ssh2 gets round to noticing that their forwarded channels closed -- in between, a
    // fast-path acquire would hand out a dead client.
    const entries = (pool as unknown as { entries: Map<string, { client: import("ssh2").Client }> }).entries;
    const hop = [...entries.values()].find((e) => e.client !== c1 && e.client !== c2);
    expect(hop).toBeDefined();
    let sizeAtHopDeath: number | undefined;
    const record = () => {
      sizeAtHopDeath ??= pool?.size;
    };
    hop?.client.on("end", record).on("close", record).on("error", record);

    for (const conn of bastion.live) conn.end();
    await waitFor(() => pool?.size === 0);
    expect(sizeAtHopDeath).toBe(0);

    // A fresh acquire redials both the bastion and the target.
    const again = await pool.acquire(target("t1.test"));
    expect((await exec(again, "hostname")).stdout.trim()).toBe("i-am-t1");
    expect(bastion.sessions).toBe(2);
    pool.release(again);
  });

  it("hops with different credentials never share a bastion connection", async () => {
    const { bastion, t1, t2 } = await topology();
    const keyA = join(fakeHome.path, "key_a");
    const keyB = join(fakeHome.path, "key_b");
    writeFileSync(keyA, ed25519KeyPair().private);
    writeFileSync(keyB, ed25519KeyPair().private);
    // Same bastion address and login, different identity file.
    sshG.table.set("bastion-a.test", sshGOutput(bastion.port, [`identityfile ${keyA}`]));
    sshG.table.set("bastion-b.test", sshGOutput(bastion.port, [`identityfile ${keyB}`]));
    sshG.table.set("t1.test", sshGOutput(t1.port, ["proxyjump bastion-a.test"]));
    sshG.table.set("t2.test", sshGOutput(t2.port, ["proxyjump bastion-b.test"]));
    pool = new ConnectionPool();

    const [c1, c2] = await Promise.all([pool.acquire(target("t1.test")), pool.acquire(target("t2.test"))]);
    expect(bastion.sessions).toBe(2);
    expect(pool.size).toBe(4);
    pool.release(c1);
    pool.release(c2);
  });

  it("a direct call to the bastion with the same credentials shares the hop entry", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();

    const viaJump = await pool.acquire(target("t1.test"));
    // No password: the hop was resolved with the default offer too, so this is the same
    // credential on the same route -- one authenticated session is enough for both.
    const direct = await pool.acquire({ host: "bastion.test" });
    expect(bastion.sessions).toBe(1);
    expect(pool.size).toBe(2);
    pool.release(viaJump);
    pool.release(direct);
  });

  it("a target whose connect() throws synchronously gives its hop ref back", async () => {
    // ssh2 validates the config inside connect() and throws before any event fires. The
    // forwarded channel must be closed and the target's ref on the SHARED hop released --
    // not the bastion ended (siblings may ride on it), and not the ref leaked (the hop would
    // then never go idle, never expire, and hold a cap slot for the life of the process).
    await topology();
    const garbage = join(fakeHome.path, "not_a_key");
    writeFileSync(garbage, "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5\n-----END OPENSSH PRIVATE KEY-----\n");
    pool = new ConnectionPool();

    await expect(pool.acquire({ host: "t1.test", privateKeyPath: garbage })).rejects.toThrow();
    // Only the hop is pooled, and nobody holds it.
    expect(pool.size).toBe(1);
    expect(pool.stats).toEqual({ active: 0, idle: 1 });
  });

  it("a bastion refusing ONE forward releases that target's ref and keeps the bastion for others", async () => {
    const { bastion } = await topology();
    // Nothing listens on this port, so the bastion's TCP connect fails and it rejects the
    // direct-tcpip channel (what PermitOpen / a dead backend looks like).
    sshG.table.set("nowhere.test", sshGOutput(1, ["proxyjump bastion.test"]));
    pool = new ConnectionPool();

    const ok = await pool.acquire(target("t1.test"));
    await expect(pool.acquire(target("nowhere.test"))).rejects.toThrow();
    // The sibling is untouched and the hop is held by exactly one target again.
    expect((await exec(ok, "hostname")).stdout.trim()).toBe("i-am-t1");
    expect(bastion.sessions).toBe(1);
    pool.release(ok);
    ok.end();
    await waitFor(() => pool?.size === 1);
    expect(pool.stats).toEqual({ active: 0, idle: 1 });
  });

  it("a target that errors and then closes releases its hop ref ONCE, not once per event", async () => {
    // ssh2 emits close after error. Releasing on both would take a SIBLING's ref: the hop
    // would read idle while t1 still rides on it, and idle expiry or eviction would then cut
    // t1's tunnel from under it.
    const { bastion } = await topology();
    const locked = await startEchoServer("never", { rejectAuth: true });
    servers.push(locked);
    sshG.table.set("locked.test", sshGOutput(locked.port, ["proxyjump bastion.test"]));
    pool = new ConnectionPool();

    const held = await pool.acquire(target("t1.test"));
    await expect(pool.acquire(target("locked.test"))).rejects.toThrow();
    // Let the failed client's trailing close land.
    await waitFor(() => locked.live.size === 0);
    await new Promise((r) => setTimeout(r, 50));
    // t1 and the hop it holds are both still active.
    expect(pool.stats).toEqual({ active: 2, idle: 0 });
    expect(bastion.sessions).toBe(1);
    pool.release(held);
  });

  // A target behind a bastion that is not pooled yet needs TWO free slots: its own and the
  // hop's. The capacity wait used to ask only whether ONE new key fits, so with one slot free
  // the target passed admission, its hop was refused, the failed dial freed the target's slot
  // and the wait resolved at once -- a retry spin made only of microtasks. No timer, release
  // or socket event could run until the budget passed, so the whole server froze for it and
  // the call failed even though a slot freed early in the wait.
  describe("a target that needs a slot for its hop too", () => {
    async function oneSlotShort() {
      const { bastion } = await topology();
      pool = new ConnectionPool({ maxPoolSize: 2 });
      const held = await pool.acquire(target("direct.test"));
      let ticks = 0;
      const ticker = setInterval(() => ticks++, 5);
      const freed = setTimeout(() => pool?.release(held), 100);
      return {
        bastion,
        ticks: () => ticks,
        stop: () => {
          clearInterval(ticker);
          clearTimeout(freed);
        },
      };
    }

    it("acquire({ waitForCapacityMs }) parks for real and wins the slot once it frees", async () => {
      const probe = await oneSlotShort();
      const started = performance.now();
      try {
        const client = await pool?.acquire(target("t1.test"), { waitForCapacityMs: 3_000 });
        expect(performance.now() - started).toBeLessThan(3_000 * 0.75);
        // The event loop kept turning while the call waited.
        expect(probe.ticks()).toBeGreaterThan(0);
        if (client) {
          expect((await exec(client, "hostname")).stdout.trim()).toBe("i-am-t1");
          pool?.release(client);
        }
        expect(probe.bastion.sessions).toBe(1);
      } finally {
        probe.stop();
      }
    });

    it("ssh_multi_exec's capacity park does the same", async () => {
      const probe = await oneSlotShort();
      const started = performance.now();
      try {
        const [result] = await multiExec(pool as ConnectionPool, [target("t1.test")], "hostname", 3_000);
        expect(result.error).toBeUndefined();
        expect(result.stdout.trim()).toBe("i-am-t1");
        expect(performance.now() - started).toBeLessThan(3_000 * 0.75);
        expect(probe.ticks()).toBeGreaterThan(0);
      } finally {
        probe.stop();
      }
    });

    it("parked first, it lets a one-slot caller behind it take a lone freed slot, then gets the next two", async () => {
      // Capacity is handed out in arrival order, one waiter per signal, but only to a waiter
      // it fits: waking the two-slot target on a single free slot would just fail its hop
      // again, and holding the slot back for it would idle the pool. So the direct caller
      // behind it takes the lone slot, and the target is woken once two are free.
      const { bastion } = await topology();
      const extra = await Promise.all([startEchoServer("i-am-h2"), startEchoServer("i-am-d2")]);
      servers.push(...extra);
      sshG.table.set("h2.test", sshGOutput(extra[0].port));
      sshG.table.set("d2.test", sshGOutput(extra[1].port));
      pool = new ConnectionPool({ maxPoolSize: 2 });
      const p = pool;
      const [h1, h2] = await Promise.all([p.acquire(target("direct.test")), p.acquire(target("h2.test"))]);
      const order: string[] = [];
      const parkFor = (host: string) =>
        p.acquire(target(host), { waitForCapacityMs: 3_000 }).then((c) => {
          order.push(host);
          return c;
        });
      const viaHop = parkFor("t1.test");
      await new Promise((r) => setTimeout(r, 20));
      const direct = parkFor("d2.test");
      await new Promise((r) => setTimeout(r, 20));

      p.release(h1); // one slot: d2.test fits, t1.test (target + hop) does not
      const d2 = await direct;
      expect(order).toEqual(["d2.test"]);
      p.release(h2); // still one: h2 idle, d2 held
      await new Promise((r) => setTimeout(r, 20));
      expect(order).toEqual(["d2.test"]);
      p.release(d2); // two: t1.test's turn
      const t1 = await viaHop;
      expect(order).toEqual(["d2.test", "t1.test"]);
      expect((await exec(t1, "hostname")).stdout.trim()).toBe("i-am-t1");
      expect(bastion.sessions).toBe(1);
      p.release(t1);
    });

    it("a PoolFullError raised from inside a dial says how many slots the call needs", async () => {
      const probe = await oneSlotShort();
      probe.stop();
      const err = await pool?.acquire(target("t1.test")).catch((e: unknown) => e);
      expect(isPoolFullError(err)).toBe(true);
      expect((err as { slotsNeeded?: number }).slotsNeeded).toBe(2);
      // With one slot free, a wait for two times out; a wait for one resolves at once.
      expect(await pool?.waitForCapacity(30, undefined, 2)).toBe(false);
      expect(await pool?.waitForCapacity(30)).toBe(true);
      // A plain admission refusal (no hop involved) needs one.
      const filler = await pool?.acquire(target("bastion.test"));
      const plain = await pool?.acquire(target("t2.test")).catch((e: unknown) => e);
      expect(isPoolFullError(plain)).toBe(true);
      expect((plain as { slotsNeeded?: number }).slotsNeeded).toBe(1);
      if (filler) pool?.release(filler);
    });
  });

  // Several callers parked behind ONE bastion that nobody has pooled yet. Each needs its own
  // slot plus the shared hop's, so a woken caller can take the free slot, have its hop refused,
  // and hand the slot back through its failed dial. If that hand-back reached the next waiter
  // in a state where it, too, could only fail its hop, the two woke each other forever on
  // microtasks alone: no timer, release or socket event ran until the budget passed, and the
  // slot freed at 100ms was never won. These pin that the loop keeps turning -- the largest
  // gap between 5ms interval ticks stays far below the budget -- for 1, 2 and 5 waiters, and
  // for bastion waiters interleaved with direct ones.
  describe("concurrent waiters behind one unpooled bastion", () => {
    // A spin holds the loop for the WHOLE budget; a healthy run never blocks it for more than
    // a handshake's worth of synchronous crypto. The bound is half the budget (never under
    // 250ms), not a fixed 250ms: that still tells a spin from a healthy run, and a GC pause or
    // an AV scan on a loaded machine cannot fail it with no regression.
    const maxLoopGapFor = (budgetMs: number) => Math.max(250, budgetMs / 2);

    function loopMonitor() {
      let ticks = 0;
      let last = performance.now();
      let maxGap = 0;
      const ticker = setInterval(() => {
        const now = performance.now();
        maxGap = Math.max(maxGap, now - last);
        last = now;
        ticks++;
      }, 5);
      return () => {
        clearInterval(ticker);
        maxGap = Math.max(maxGap, performance.now() - last);
        return { ticks, maxGap };
      };
    }

    // Cap 2 with one slot held by a direct connection until 100ms: a bastion target (its own
    // slot plus the hop's) cannot fit before then. `bastioned` targets tN.test go through
    // bastion.test; `direct` ones dN.test do not.
    async function crowd(bastioned: number, direct: number) {
      const bastion = await startBastion();
      const held = await startEchoServer("i-am-held");
      servers.push(bastion, held);
      sshG.table.set("bastion.test", sshGOutput(bastion.port));
      sshG.table.set("held.test", sshGOutput(held.port));
      for (let i = 1; i <= bastioned; i++) {
        const s = await startEchoServer(`i-am-t${i}`);
        servers.push(s);
        sshG.table.set(`t${i}.test`, sshGOutput(s.port, ["proxyjump bastion.test"]));
      }
      for (let i = 1; i <= direct; i++) {
        const s = await startEchoServer(`i-am-d${i}`);
        servers.push(s);
        sshG.table.set(`d${i}.test`, sshGOutput(s.port));
      }
      const p = new ConnectionPool({ maxPoolSize: 2 });
      pool = p;
      const holder = await p.acquire(target("held.test"));
      return { bastion, p, freeAt100: () => setTimeout(() => p.release(holder), 100) };
    }

    // Parks every host at once; a winner runs `hostname` to prove the route, then keeps its
    // connection for `holdMs` (forever when undefined) before releasing it.
    function parkAll(p: ConnectionPool, hosts: string[], budgetMs: number, holdMs?: number) {
      const started = performance.now();
      return Promise.all(
        hosts.map(async (host) => {
          try {
            const client = await p.acquire(target(host), { waitForCapacityMs: budgetMs });
            const at = performance.now() - started;
            const out = (await exec(client, "hostname")).stdout.trim();
            if (holdMs !== undefined) setTimeout(() => p.release(client), holdMs);
            return { host, ok: true as const, at, out };
          } catch (err: unknown) {
            return { host, ok: false as const, at: performance.now() - started, err };
          }
        }),
      );
    }

    it.each([1, 2, 5])(
      "%i waiter(s) that keep what they win: the first wins at the release, the rest time out with the loop alive",
      async (n) => {
        const { bastion, p, freeAt100 } = await crowd(n, 0);
        const stop = loopMonitor();
        const timer = freeAt100();
        const budget = 800;
        try {
          const hosts = Array.from({ length: n }, (_, i) => `t${i + 1}.test`);
          const results = await parkAll(p, hosts, budget);
          const { ticks, maxGap } = stop();
          expect(maxGap).toBeLessThan(maxLoopGapFor(budget));
          expect(ticks).toBeGreaterThan(0);
          // Arrival order: t1 takes the two slots (its own and the bastion's) once they free.
          const [first, ...rest] = results;
          expect(first.ok).toBe(true);
          if (first.ok) {
            expect(first.out).toBe("i-am-t1");
            // Won at the release (~100ms), not at the end of the budget.
            expect(first.at).toBeLessThan(budget * 0.75);
          }
          // Cap 2 is then full of t1 + bastion, held: nobody else can get in.
          for (const r of rest) {
            expect(r.ok).toBe(false);
            if (!r.ok) {
              expect(isPoolFullError(r.err)).toBe(true);
              expect((r.err as { waitedMs?: number }).waitedMs).toBe(budget);
            }
          }
          expect(bastion.sessions).toBe(1);
        } finally {
          clearTimeout(timer);
          stop();
        }
      },
    );

    it.each([1, 2, 5])(
      "%i waiter(s) that release what they win: every one gets through, with the loop alive",
      async (n) => {
        const { p, freeAt100 } = await crowd(n, 0);
        const stop = loopMonitor();
        const timer = freeAt100();
        try {
          const hosts = Array.from({ length: n }, (_, i) => `t${i + 1}.test`);
          const results = await parkAll(p, hosts, 5_000, 20);
          const { maxGap } = stop();
          expect(maxGap).toBeLessThan(maxLoopGapFor(5_000));
          expect(results.map((r) => (r.ok ? r.out : String(r.err)))).toEqual(
            hosts.map((h) => `i-am-${h.slice(0, -5)}`),
          );
        } finally {
          clearTimeout(timer);
          stop();
        }
      },
    );

    it("bastion waiters interleaved with direct ones: all get through, with the loop alive", async () => {
      const { p, freeAt100 } = await crowd(3, 2);
      const stop = loopMonitor();
      const timer = freeAt100();
      try {
        const hosts = ["t1.test", "d1.test", "t2.test", "d2.test", "t3.test"];
        const results = await parkAll(p, hosts, 5_000, 20);
        const { maxGap } = stop();
        expect(maxGap).toBeLessThan(maxLoopGapFor(5_000));
        expect(results.map((r) => (r.ok ? r.out : String(r.err)))).toEqual(hosts.map((h) => `i-am-${h.slice(0, -5)}`));
      } finally {
        clearTimeout(timer);
        stop();
      }
    });

    it("ssh_multi_exec over two hosts behind the bastion: the second is re-counted once the first pools the hop", async () => {
      // Both workers park needing two (own slot + hop). t1 wins at 100ms and pools the bastion;
      // when it releases, one free slot is all t2 needs. multiExec's park must re-count against
      // the pool as it is then (the refused keys), not trust the two it parked with -- a stale
      // count left t2 parked until the budget ran out.
      const { bastion, p, freeAt100 } = await crowd(2, 0);
      const stop = loopMonitor();
      const timer = freeAt100();
      try {
        const started = performance.now();
        const results = await multiExec(p, [target("t1.test"), target("t2.test")], "hostname", 2_000);
        const elapsed = performance.now() - started;
        expect(results.map((r) => r.error ?? r.stdout.trim())).toEqual(["i-am-t1", "i-am-t2"]);
        // A stale count left t2 parked for the whole 2_000ms budget.
        expect(elapsed).toBeLessThan(2_000 * 0.75);
        expect(bastion.sessions).toBe(1);
        expect(stop().maxGap).toBeLessThan(maxLoopGapFor(2_000));
      } finally {
        clearTimeout(timer);
        stop();
      }
    });

    it("bastion waiters interleaved with direct ones that keep what they win: no spin while they starve", async () => {
      // d1 takes the one free slot at once and keeps it; from 100ms the other slot is free
      // (held goes idle), but a bastion waiter needs two, so both must sit out their budget
      // parked, not spinning.
      const { p, freeAt100 } = await crowd(2, 1);
      const stop = loopMonitor();
      const timer = freeAt100();
      const budget = 600;
      try {
        const results = await parkAll(p, ["d1.test", "t1.test", "t2.test"], budget);
        const { maxGap } = stop();
        expect(maxGap).toBeLessThan(maxLoopGapFor(budget));
        expect(results[0].ok).toBe(true);
        for (const r of results.slice(1)) {
          expect(r.ok).toBe(false);
          if (!r.ok) expect(isPoolFullError(r.err)).toBe(true);
        }
      } finally {
        clearTimeout(timer);
        stop();
      }
    });

    it("a bastion waiter woken on one slot before it knew about its hop hands the slot to the direct caller behind it", async () => {
      // Why a dial refused for capacity still signals: t1 was refused at its OWN level (the
      // cap was full outright), so it parked needing one slot and is first in line when one
      // frees. Its retry takes the slot, its hop is refused, and only the failed dial's signal
      // tells d1 -- parked behind it, needing one -- that the slot is free again. It does not
      // cycle: t1 re-parks knowing it needs two, which one free slot cannot serve.
      const { p } = await crowd(1, 2);
      const other = await p.acquire(target("d2.test"));
      const stop = loopMonitor();
      try {
        const started = performance.now();
        const t1 = p.acquire(target("t1.test"), { waitForCapacityMs: 600 }).catch((e: unknown) => e);
        await new Promise((r) => setTimeout(r, 20));
        const d1 = p.acquire(target("d1.test"), { waitForCapacityMs: 600 });
        await new Promise((r) => setTimeout(r, 20));
        p.release(other); // one slot: t1 is woken first, but d1 is the one it fits
        const won = await d1;
        // d1 wins right after the release (~40ms); a missed hand-off waits out the 600ms budget.
        expect(performance.now() - started).toBeLessThan(600 * 0.75);
        expect((await exec(won, "hostname")).stdout.trim()).toBe("i-am-d1");
        expect(isPoolFullError(await t1)).toBe(true);
        expect(stop().maxGap).toBeLessThan(maxLoopGapFor(600));
      } finally {
        stop();
      }
    });
  });

  it("a full pool admitting a target behind an idle pooled bastion evicts another idle entry, not the bastion", async () => {
    // Eviction picked the FIRST idle entry in insertion order, before the dial, without
    // knowing the route. An idle bastion (its last target gone) is usually the oldest entry,
    // so it was ended -- and the target's hop acquire then redialed it, evicting a second
    // entry to do so: an extra bastion login and an idle connection lost for nothing.
    const { bastion } = await topology();
    const other = await startEchoServer("i-am-other");
    servers.push(other);
    sshG.table.set("other.test", sshGOutput(other.port));
    pool = new ConnectionPool({ maxPoolSize: 3 });
    const p = pool;

    // The bastion goes idle once t1 is gone: [bastion (idle)].
    const t1 = await p.acquire(target("t1.test"));
    p.release(t1);
    t1.end();
    await waitFor(() => p.size === 1);
    // [bastion (idle), direct (idle), other (held)] -- full.
    const direct = await p.acquire(target("direct.test"));
    p.release(direct);
    const held = await p.acquire(target("other.test"));
    expect(p.stats).toEqual({ active: 1, idle: 2 });

    const t2 = await p.acquire(target("t2.test"));
    expect((await exec(t2, "hostname")).stdout.trim()).toBe("i-am-t2");
    // The bastion was reused, not redialed; the idle direct connection made room.
    expect(bastion.sessions).toBe(1);
    expect(p.size).toBe(3);
    expect(p.connectCount).toBe(5); // bastion, t1, direct, other, t2 -- no second bastion
    p.release(t2);
    p.release(held);
  });

  it("drain closes hop connections too", async () => {
    const { bastion } = await topology();
    pool = new ConnectionPool();
    const c1 = await pool.acquire(target("t1.test"));
    pool.release(c1);
    pool.drain();
    await waitFor(() => bastion.live.size === 0);
  });
});
