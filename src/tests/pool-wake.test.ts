import { EventEmitter } from "node:events";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// Capacity wake-ups: FIFO, one waiter at a time, with the config resolved once per waiter.
//
// Every capacity signal used to wake EVERY parked caller, and each re-ran resolveConfig (a
// synchronous key read) and the pool-key fingerprint (scryptSync for a password) before all
// but one found the pool full again and re-parked. N parked callers and N releases cost
// O(N^2) resolves and KDF runs, all on the event loop. These tests pin the fix: a parked
// acquire resolves its config and key once, a signal wakes the head of the queue, and the
// signal is passed on whenever the woken caller leaves the capacity unused.
// ---------------------------------------------------------------------------

vi.mock("../ssh.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ssh.js")>();
  return {
    ...actual,
    connectWithProxy: vi.fn(),
    resolveConfig: vi.fn(actual.resolveConfig),
    // Pins the pool's own admission timing (resolve and admit in one turn once a host's
    // `ssh -G` answer is memoized); the async warm-up itself is async-spawns.test.ts's.
    sshConfigIsWarm: () => true,
  };
});
// `ssh -G` reported unavailable: resolveConfig's no-ssh-client fallback, no subprocess per host.
vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    runArgs: vi.fn((cmd: string, args: string[], opts?: Parameters<typeof actual.runArgs>[2]) =>
      cmd === "ssh" && args[0] === "-G" ? { ok: false, stdout: "" } : actual.runArgs(cmd, args, opts),
    ),
  });
});
// A pass-through spy on the KDF the password fingerprint runs.
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  const scryptSync = vi.fn(actual.scryptSync);
  return { ...actual, default: { ...actual, scryptSync }, scryptSync };
});

import { scryptSync } from "node:crypto";
import { ConnectionPool } from "../pool.js";
import { connectWithProxy, resolveConfig } from "../ssh.js";

const mockedConnect = vi.mocked(connectWithProxy);
const resolveSpy = vi.mocked(resolveConfig);
const scryptSpy = vi.mocked(scryptSync);

function makeFakeClient() {
  const client = new EventEmitter() as any;
  client.end = () => queueMicrotask(() => client.emit("close"));
  return client;
}

// Lets every queued continuation run: wakes, retries and their dials are microtask chains.
const settle = () => new Promise((r) => setImmediate(r));

let pool: ConnectionPool;

beforeEach(() => {
  mockedConnect.mockReset();
  mockedConnect.mockImplementation(async () => makeFakeClient());
});

afterEach(() => {
  pool?.drain();
});

describe("ConnectionPool capacity wake-ups", () => {
  it("resolves and fingerprints each parked password-auth caller once, not once per release", async () => {
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    resolveSpy.mockClear();
    scryptSpy.mockClear();

    const N = 50;
    const order: number[] = [];
    // Each waiter takes the single slot in turn and gives it straight back: N releases, every
    // one of them a capacity signal with the rest of the queue still parked.
    const waiters = Array.from({ length: N }, (_, i) =>
      pool
        .acquire({ host: `w${i}.test`, username: "u", password: "pw" }, { waitForCapacityMs: 20_000 })
        .then((client) => {
          order.push(i);
          pool.release(client);
        }),
    );
    await settle();
    expect(order).toEqual([]); // all parked behind the holder
    pool.release(held);
    await Promise.all(waiters);

    expect(resolveSpy).toHaveBeenCalledTimes(N);
    // One KDF run per caller: its key is computed once and reused for every retry.
    expect(scryptSpy).toHaveBeenCalledTimes(N);
    // ...and the queue was served in arrival order.
    expect(order).toEqual(Array.from({ length: N }, (_, i) => i));
  });

  it("keeps a waiter's place in line when a fail-fast caller steals the slot it was woken for", async () => {
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    const order: string[] = [];
    const park = (name: string) =>
      // Short budgets throughout, so a lost wake fails on an assertion, not the test timeout.
      pool.acquire({ host: `${name}.test` }, { waitForCapacityMs: 2_000 }).then((client) => {
        order.push(name);
        pool.release(client);
      });
    const a = park("a");
    await settle();
    const b = park("b");
    await settle();

    // The release wakes A, but a bare acquire in the same synchronous segment takes the slot
    // before A's retry runs. A loses the race and parks again -- still ahead of B.
    pool.release(held);
    const thief = pool.acquire({ host: "thief.test" });
    const stolen = await thief;
    await settle();
    expect(order).toEqual([]);

    pool.release(stolen);
    await Promise.all([a, b]);
    expect(order).toEqual(["a", "b"]);
  });

  it("passes a signal on when the woken waiter leaves the slot unused", async () => {
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    // The head is woken and then never acquires (a fan-out declared starved does exactly this).
    const idle = pool.waitForCapacity(2_000);
    const next = pool.waitForCapacity(100);
    pool.release(held);
    expect(await idle).toBe(true);
    // Not left to sleep out its timer: the unused slot is offered on.
    expect(await next).toBe(true);
  });

  it("does not strand a slot behind a waiter that aborted or timed out before the signal", async () => {
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    const gaveUp = new AbortController();
    const aborted = pool.waitForCapacity(20_000, gaveUp.signal);
    const timedOut = pool.acquire({ host: "short.test" }, { waitForCapacityMs: 5 }).catch((e: Error) => e);
    const patient = pool.acquire({ host: "patient.test" }, { waitForCapacityMs: 20_000 });
    gaveUp.abort();
    expect(await aborted).toBe(false);
    expect(String(await timedOut)).toMatch(/no slot became available to this call within 5ms/);

    pool.release(held);
    const client = await patient; // the slot went to the one caller still waiting
    pool.release(client);
  });

  it("passes the slot on when the woken caller's dial fails", async () => {
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    mockedConnect.mockImplementationOnce(async () => {
      throw new Error("connect ECONNREFUSED");
    });
    const doomed = pool.acquire({ host: "doomed.test" }, { waitForCapacityMs: 2_000 }).catch((e: Error) => e);
    await settle();
    const next = pool.acquire({ host: "next.test" }, { waitForCapacityMs: 2_000 });
    await settle();
    pool.release(held);
    expect(String(await doomed)).toMatch(/ECONNREFUSED/);
    pool.release(await next);
  });

  it("wakes a second parked caller for the same host into the dial the first one started", async () => {
    // One release frees one slot. The first in line dials it; the second, parked for the SAME
    // host, needs no slot of its own -- it joins that dial -- so it is woken too rather than
    // left to sleep until some unrelated release or its own timeout.
    pool = new ConnectionPool({ maxPoolSize: 1 });
    const held = await pool.acquire({ host: "holder.test" });
    const first = pool.acquire({ host: "same.test" }, { waitForCapacityMs: 2_000 });
    const second = pool.acquire({ host: "same.test" }, { waitForCapacityMs: 2_000 });
    await settle();
    pool.release(held);
    const started = performance.now();
    const [a, b] = await Promise.all([first, second]);
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(a).toBe(b);
    expect(mockedConnect).toHaveBeenCalledTimes(2); // the holder, and ONE dial for same.test
    pool.release(a);
    pool.release(b);
  });

  it("wakes a waiter on one free slot once the bastion it was short of has been pooled by someone else", async () => {
    // W parks needing two slots (its target plus the unpooled hop h.test). Another caller then
    // pools h.test, so ONE slot is all W needs -- but the count W parked with still says two.
    // That count must not be read as stale truth: the release that frees one slot has to reach
    // W, or it sleeps its whole budget with a slot it could use sitting free.
    mockedConnect.mockImplementation(async (resolved: any, _visited: any, hopSource: any) => {
      if (resolved.connectConfig.host === "t.test" && hopSource) {
        await hopSource.acquire(resolveConfig({ host: "h.test" }), new Set(["t.test:22"]));
      }
      return makeFakeClient();
    });
    pool = new ConnectionPool({ maxPoolSize: 3 });
    const a = await pool.acquire({ host: "a.test" });
    const b = await pool.acquire({ host: "b.test" });
    await pool.acquire({ host: "c.test" });
    const w = pool.acquire({ host: "t.test" }, { waitForCapacityMs: 1_500 });
    await settle();
    // Wakes W: t.test evicts a.test, the hop then finds no slot, and W re-parks needing two.
    pool.release(a);
    await settle();
    await settle();
    await pool.acquire({ host: "h.test" }); // the hop, pooled and held by another caller
    pool.release(b); // one slot: t.test takes it and rides the pooled hop
    const started = performance.now();
    const client = await w;
    expect(performance.now() - started).toBeLessThan(500);
    pool.release(client);
  });
});
