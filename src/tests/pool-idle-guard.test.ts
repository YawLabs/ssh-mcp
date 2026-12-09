import { EventEmitter } from "node:events";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The idle-expiry timer may only ever close and unmap the entry it was armed for. Every path
// that unmaps an entry clears that timer first today; this pins the timer's own guard, so a
// future unmap path that forgets the clear cannot close a fresh connection redialed under the
// same key. Only connectWithProxy is mocked.
vi.mock("../ssh.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ssh.js")>();
  return { ...actual, connectWithProxy: vi.fn() };
});

import { ConnectionPool } from "../pool.js";
import { connectWithProxy } from "../ssh.js";

const mockedConnect = vi.mocked(connectWithProxy);

interface FakeClient extends EventEmitter {
  end: () => void;
  ended: boolean;
}

function fakeClient(): FakeClient {
  const c = new EventEmitter() as FakeClient;
  c.ended = false;
  c.end = () => {
    c.ended = true;
  };
  return c;
}

const CONFIG = { host: "198.51.100.9", username: "u", port: 22, password: "pw" };

let pool: ConnectionPool;
beforeEach(() => {
  mockedConnect.mockReset();
  pool = new ConnectionPool({ idleTtlMs: 1000 });
});
afterEach(() => {
  vi.useRealTimers();
  pool.drain();
});

describe("ConnectionPool idle expiry", () => {
  it("an orphaned idle timer does not close or unmap a connection redialed under its key", async () => {
    const first = fakeClient();
    const second = fakeClient();
    mockedConnect.mockResolvedValueOnce(first as never).mockResolvedValueOnce(second as never);
    // Warm the key (resolveConfig's `ssh -G`) on real timers, then freeze time.
    const c1 = await pool.acquire(CONFIG);
    expect(c1).toBe(first);
    vi.useFakeTimers();
    pool.release(c1); // arms first's idle timer

    // An unmap path that forgot to clear the timer (none does today).
    const entries = (pool as unknown as { entries: Map<string, unknown> }).entries;
    const [key] = [...entries.keys()];
    entries.delete(key);

    const c2 = await pool.acquire(CONFIG);
    expect(c2).toBe(second);
    vi.advanceTimersByTime(1000); // first's orphaned timer fires

    expect(second.ended).toBe(false);
    expect(pool.size).toBe(1);
    expect(await pool.acquire(CONFIG)).toBe(second);
    expect(mockedConnect).toHaveBeenCalledTimes(2);
  });

  it("still closes and unmaps an idle entry when its own timer fires", async () => {
    const only = fakeClient();
    mockedConnect.mockResolvedValueOnce(only as never);
    const c = await pool.acquire(CONFIG);
    vi.useFakeTimers();
    pool.release(c);
    vi.advanceTimersByTime(999);
    expect(only.ended).toBe(false);
    vi.advanceTimersByTime(1);
    expect(only.ended).toBe(true);
    expect(pool.size).toBe(0);
  });
});
