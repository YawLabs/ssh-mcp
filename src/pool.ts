import { createHmac, type Hmac, randomBytes, scryptSync } from "node:crypto";
import type { Client, ConnectConfig } from "ssh2";
import {
  type ChannelOpenCounter,
  connectWithProxy,
  countChannelOpens,
  enhanceSshError,
  type JumpHopSource,
  preChannelFailureClient,
  type ResolvedConfig,
  resolveConfig,
  type SSHConfig,
  sshConfigIsWarm,
  warmSshConfig,
} from "./ssh.js";

// What one admission handed out. `reused` is true only for the fast path (an entry that was
// already pooled): withConnection retries a dead-connection failure on those alone, because
// a client this call just dialed has nothing stale about it. `resolved` is the config the
// connection was built from, for diagnosing a later failure on it.
interface Acquired {
  client: Client;
  reused: boolean;
  resolved: ResolvedConfig;
}

// acquireEntry()'s result: Acquired, but with the entry itself, which a hop acquire needs to
// link the target it is carrying (see PoolEntry.via). Looking the entry up again after the
// await would race markDead.
interface AcquiredEntry {
  entry: PoolEntry;
  reused: boolean;
  resolved: ResolvedConfig;
}

interface PoolEntry {
  client: Client;
  key: string;
  refCount: number;
  idleTimer: ReturnType<typeof setTimeout> | null;
  /**
   * False from registration until the first caller takes a ref. The dialing factory registers
   * the entry with refCount 0 and its caller only bumps it after an `await` hop, so without this
   * flag findEvictable() saw a brand-new connection as idle and a concurrent acquire for another
   * key could end() it before its own dialer ever used it (wasted dial, possible redial loop).
   */
  claimed: boolean;
  /** Set by markDead: the client closed, ended or errored. */
  dead: boolean;
  /**
   * The pooled ProxyJump hop this connection is tunnelled through, if any. The hop entry holds
   * one ref per target riding on it (taken by connectWithProxy via the pool's JumpHopSource,
   * released when the target's client closes), so it is never idle -- never evictable or
   * idle-expired -- while a target still needs it.
   */
  via?: PoolEntry;
  /**
   * Targets tunnelled through THIS entry's connection. When this connection dies their
   * forwarded channels die with it, so they are pulled from the pool and ended at once rather
   * than left mapped until ssh2 notices -- a fast-path acquire in between would hand out a
   * dead client.
   */
  dependents: Set<PoolEntry>;
  /**
   * Set once this entry has carried a ProxyJump target. Kept after its last target closes: an
   * idle bastion is the entry a routed admission is most likely about to REUSE, so
   * findEvictable() passes it over for such an admission while another idle entry is there.
   */
  servedAsHop: boolean;
}

export interface PoolOptions {
  /**
   * Milliseconds before an idle connection is closed. Default: 60000 (60s). Clamped to
   * 2147483647 (the longest delay setTimeout honors); a negative or non-number value means the default.
   */
  idleTtlMs?: number;
  /**
   * Maximum number of connections in the pool, counting dials still in flight.
   * Default: 100, overridable via the
   * `SSH_MCP_MAX_POOL_SIZE` env var; a value that is not a positive integer means that default.
   * When at capacity, the pool first tries to evict
   * an idle entry; if no idle entry can be evicted (every slot is in use or dialing),
   * `acquire()` rejects with a {@link PoolFullError} ("Connection pool is full") -- at once
   * by default, or once `waitForCapacityMs` (see {@link AcquireOptions}) passes without winning a slot.
   * Bump this for fan-out workloads against many distinct hosts (e.g. `ssh_multi_exec`
   * across a large fleet, which runs at most this many hosts at once).
   *
   * ProxyJump hop connections are pooled entries too and count toward the cap: one target
   * behind one bastion takes two slots, and N targets behind that bastion take N + 1, since
   * they share one hop connection (same hop credentials and upstream route).
   *
   * The cap counts pooled entries and in-flight dials, not sockets: a connection
   * `withConnection` retired after a channel failed to open on it leaves the count at once
   * (its key redials), yet stays open until the other callers still holding it release it.
   * Live sockets can therefore briefly exceed the cap by the number of such retired clients.
   */
  maxPoolSize?: number;
}

export interface AcquireOptions {
  /**
   * How long `acquire()` / `withConnection()` may wait for a slot when the pool is full,
   * in milliseconds. Default 0: reject at once with a {@link PoolFullError}. With a budget,
   * the caller parks in line (see `waitForCapacity`) and retries when a capacity signal reaches it, until a
   * slot is won or the budget is spent, then rejects with a {@link PoolFullError} whose
   * message says "no slot became available to this call within <budget>ms". Only a capacity rejection is
   * waited out; connect failures and a drained pool reject at once as before.
   */
  waitForCapacityMs?: number;
}

/** `code` of the error `acquire()` throws when no slot is free. Match on this, not on the message. */
export const POOL_FULL_ERROR_CODE = "ERR_SSH_MCP_POOL_FULL";

/**
 * Thrown by `acquire()` when a new connection is needed and no slot is free: every slot is
 * held by an in-use entry or an in-flight dial, and no idle entry can be evicted. Distinct
 * from connect and exec failures so a caller that can wait (see `waitForCapacity`) retries
 * only on this. `waitedMs` is set when the caller asked to wait and the budget ran out; the
 * message then carries the "no slot became available to this call within <n>ms" suffix and a
 * remedy sentence -- appended here, once, so no caller has to add it.
 */
export class PoolFullError extends Error {
  readonly code = POOL_FULL_ERROR_CODE;
  readonly maxPoolSize: number;
  readonly waitedMs?: number;
  /**
   * How many free slots the refused acquire needs to fit: 1, plus one for each ProxyJump hop
   * connection it would have to dial (a hop not pooled yet). Pass it to `waitForCapacity` so
   * the park lasts until that many fit. A park that only asked whether ONE new key fits woke
   * at once for a target whose bastion still had no slot, and the retry/wake cycle ran on
   * microtasks alone -- the event loop starved for the whole budget.
   */
  readonly slotsNeeded: number;
  constructor(maxPoolSize: number, waitedMs?: number, slotsNeeded = 1) {
    // This text reaches an MCP caller verbatim as the tool result, so it names the knob and,
    // on the waited form, what to do. Only the "Connection pool is full (" prefix is stable;
    // match on `code` / isPoolFullError(), never on the rest.
    const base = `Connection pool is full (${maxPoolSize} connections in use or dialing, the SSH_MCP_MAX_POOL_SIZE cap)`;
    super(
      waitedMs === undefined
        ? base
        : // "became available to this call", not "freed up": a slot can free during the wait and
          // still go to a caller ahead in line, or to a fail-fast caller that got there first.
          `${base}; no slot became available to this call within ${Math.round(waitedMs)}ms. Retry once the calls holding the slots finish, or raise the cap (SSH_MCP_MAX_POOL_SIZE in the MCP server's environment).`,
    );
    this.name = "PoolFullError";
    this.maxPoolSize = maxPoolSize;
    this.slotsNeeded = slotsNeeded;
    if (waitedMs !== undefined) this.waitedMs = waitedMs;
  }
}

/**
 * True for the pool's capacity rejection. Checks `code` rather than `instanceof`, so it still
 * holds when two copies of this module are loaded (the CLI and library bundles are separate).
 */
export function isPoolFullError(err: unknown): err is PoolFullError {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === POOL_FULL_ERROR_CODE;
}

// The pool keys behind a PoolFullError's `slotsNeeded`: the level that found no slot, then each
// level above it up to the refused acquire's own key. A parked acquire re-counts its need from
// these against the CURRENT pool (canServe) instead of trusting the count from its last
// refusal, which goes stale the moment another caller pools one of those hops -- the waiter then
// needs fewer slots than it parked with, and a signal freeing exactly that many must reach it.
// Kept off the error object: a key folds in the auth fingerprint, which never reaches a caller.
const refusedKeys = new WeakMap<PoolFullError, readonly string[]>();

function poolFullFor(maxPoolSize: number, keys: readonly string[]): PoolFullError {
  const err = new PoolFullError(maxPoolSize, undefined, keys.length);
  refusedKeys.set(err, keys);
  return err;
}

/** `code` of the error `acquire()` throws once the pool has been drained. */
const POOL_DRAINED_ERROR_CODE = "ERR_SSH_MCP_POOL_DRAINED";

// A drain is a deliberate shutdown, not an SSH failure: this error is rethrown as-is, never run
// through enhanceSshError, which would spawn the environment diagnostics (the very shutdown-path
// cost acquireNow's early drained check avoids) and blame the SSH setup for it.
class PoolDrainedError extends Error {
  readonly code = POOL_DRAINED_ERROR_CODE;
  constructor(message: string) {
    super(message);
    this.name = "PoolDrainedError";
  }
}

function isPoolDrainedError(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === POOL_DRAINED_ERROR_CODE;
}

// setTimeout clamps anything above a signed 32-bit millisecond count to 1ms.
const MAX_TIMER_MS = 2_147_483_647;
const DEFAULT_IDLE_TTL_MS = 60_000;

// Option values are validated the way the env var is: a library caller passing NaN used to get an
// uncapped pool (`size >= NaN` is always false) and 0 a pool that refused every acquire.
function validMaxPoolSize(value: number | undefined): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : defaultMaxPoolSize();
}

// Clamped like the capacity-wait timer: an idleTtlMs past MAX_TIMER_MS used to reach setTimeout
// verbatim, which Node turns into 1ms, so every released connection closed at once.
function validIdleTtlMs(value: number | undefined): number {
  return typeof value === "number" && value >= 0 ? Math.min(value, MAX_TIMER_MS) : DEFAULT_IDLE_TTL_MS;
}

function defaultMaxPoolSize(): number {
  // Digits only, after a trim. Number.parseInt reads a prefix, so "10abc" was 10 and
  // "1e2" was 1 -- a typo silently capped the pool (and ssh_multi_exec) instead of
  // falling back to the default.
  const raw = process.env.SSH_MCP_MAX_POOL_SIZE?.trim();
  if (!raw || !/^\d+$/.test(raw)) return 100;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 100;
}

// Distinct credentials must not collide on one pooled connection. The pool keys on
// username@host:port, but two calls to the same target that differ only in auth
// (different key, password vs key, different password) would otherwise reuse the
// first caller's authenticated connection and silently ignore the second's
// credential. Fold a short fingerprint of the resolved auth material into the key
// so they get distinct entries. Same effective credential -> same fingerprint ->
// reuse still works.
//
// The fingerprint is KEYED with a secret drawn once per process and never written
// anywhere. A plain digest of the credential would be a verifier: anyone who saw a
// pool key could test password guesses against it offline. Keyed, it is useless
// outside this process, and it only has to be stable within one process, because
// the pool itself lives no longer than that.
const AUTH_FINGERPRINT_SECRET = randomBytes(32);

// The password goes through scrypt rather than straight into the HMAC, so it is
// never processed by a fast general-purpose digest. The secret above is what makes
// the result unguessable; the KDF is defense in depth, so its cost is kept low
// (a few ms per call, machine-dependent): this runs on every acquire() that carries
// a password, pool hits included, synchronously, on the event loop.
const PASSWORD_SCRYPT_COST = 1024;

// Each field goes in as tag, 4-byte length, bytes. Without the length the field
// boundaries are ambiguous: a private key ending in "a/sock" with no agent would
// feed the HMAC the same bytes as the shorter key plus agent "/sock".
function updateField(h: Hmac, tag: string, value: Buffer | string): void {
  const bytes = typeof value === "string" ? Buffer.from(value, "utf8") : value;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length);
  h.update(tag);
  h.update(len);
  h.update(bytes);
}

// Also folds in the ProxyJump chain: the key names the RESOLVED hostname, and two aliases can
// share one (`HostName 10.0.1.5` behind `ProxyJump bastion-prod` and behind `bastion-stage`,
// overlapping RFC 1918 space). Without the route they shared one pooled connection, so a call
// to the stage alias ran on the prod host.
//
// The expanded ProxyCommand is a route in the same sense: two aliases with one HostName behind
// different tunnels (`ssh -W %h:%p bastion-prod` vs `bastion-stage`) are different hosts.
function poolKeyFingerprint(cc: ConnectConfig, proxyJump: string | undefined, proxyCommand?: string): string {
  const h = createHmac("sha256", AUTH_FINGERPRINT_SECRET);
  if (proxyJump) updateField(h, "j", proxyJump);
  if (proxyCommand) updateField(h, "c", proxyCommand);
  if (cc.privateKey) updateField(h, "k", cc.privateKey as Buffer | string);
  if (cc.password !== undefined) {
    updateField(h, "p", scryptSync(cc.password, AUTH_FINGERPRINT_SECRET, 32, { N: PASSWORD_SCRYPT_COST }));
  }
  // ssh2 types `agent` as string | BaseAgent; resolveConfig only ever sets a string
  // socket path, so fingerprint that and ignore the (unused) object form.
  if (typeof cc.agent === "string") updateField(h, "a", cc.agent);
  return h.digest("hex").slice(0, 32);
}

// resolveConfig() does real I/O (readFileSync on privateKeyPath, `ssh -G`) and can
// throw. It used to sit OUTSIDE acquire()'s diagnostic wrapper, so a bad
// privateKeyPath escaped as a raw readFileSync ENOENT with none of the
// auto-diagnostics this server advertises. Routed through the same
// `enhanceSshError` helper the connect path uses -- one shape, not two.
//
// The `ssh -G` lookups are warmed first (warmSshConfig), off the event loop, so the
// synchronous resolveConfig() finds them memoized instead of spawning. A host already in
// the memo (every acquire after its first) skips the warm-up and resolves SYNCHRONOUSLY,
// so the steady-state acquire still resolves and admits in the caller's own turn, as it
// always has. The result is a promise only when something had to be awaited.
function resolveOrDiagnose(config: SSHConfig): ResolvedConfig | Promise<ResolvedConfig> {
  if (!sshConfigIsWarm(config)) return warmSshConfig(config).then(() => resolveNowOrDiagnose(config));
  return resolveNowOrDiagnose(config);
}

function resolveNowOrDiagnose(config: SSHConfig): ResolvedConfig | Promise<never> {
  try {
    return resolveConfig(config);
  } catch (err: unknown) {
    return enhanceSshError(err, config.host).then((enhanced) => {
      throw enhanced;
    });
  }
}

// Memoized per ResolvedConfig: a parked acquire retries admission on the SAME resolved, and the
// fingerprint (scryptSync for a password) is the expensive part of an admission. Every input to
// the key is fixed once resolveConfig returns -- connectWithProxy sets a hop's proxyJump before
// the hop is ever keyed, and mutates only `algorithms` / `failedJumpHop`, which the key ignores.
const poolKeys = new WeakMap<ResolvedConfig, string>();

function poolKey(resolved: ResolvedConfig): string {
  let key = poolKeys.get(resolved);
  if (key === undefined) {
    const cc = resolved.connectConfig;
    key = `${cc.username}@${cc.host}:${cc.port}#${poolKeyFingerprint(cc, resolved.proxyJump, resolved.proxyCommand)}`;
    poolKeys.set(resolved, key);
  }
  return key;
}

// A caller parked in waitForCapacity(). The queue is ordered by `seq`, and notifyCapacity()
// wakes the first one the freed capacity can serve.
interface CapacityWaiter {
  /**
   * Place in line. An acquire that waits keeps the `seq` of its FIRST park across every re-park,
   * so losing a woken retry to a fail-fast caller does not send it behind later arrivals.
   */
  seq: number;
  /** New connections it needs (see PoolFullError.slotsNeeded). */
  slots: number;
  /**
   * The keys `slots` counted (see refusedKeys), when the pool knows them. canServe() then counts
   * only those not pooled or dialing right now, so `slots` is a fallback, not the truth.
   */
  needs?: readonly string[];
  /**
   * The parked acquire's pool key, when the pool knows it (an internal wait; the public
   * waitForCapacity() has none). Such a waiter can be served with no free slot once its key is
   * pooled or dialing, since its retry reuses or joins that connection.
   */
  key?: string;
  wake: () => void;
}

interface Inflight {
  promise: Promise<Client>;
  resolved: ResolvedConfig;
}

// How acquireEntry() turns a failed dial into what its caller throws. `dialResolved` is the
// config the dial actually ran with (the first caller's, for a joined dial).
// May be async: enhanceSshError awaits its diagnostics.
type DialErrorMapper = (err: unknown, dialResolved: ResolvedConfig) => unknown;

// No caller holds it. An unclaimed entry -- just registered, its dialer's ref not yet taken --
// is in use, not idle (see PoolEntry.claimed). A hop entry with targets riding on it holds
// their refs, so it is never evictable while a tunnel needs it.
function isEvictable(e: PoolEntry): boolean {
  return e.refCount === 0 && e.claimed;
}

function endQuietly(client: Client): void {
  try {
    client.end();
  } catch {
    // already closed
  }
}

export class ConnectionPool {
  private entries = new Map<string, PoolEntry>();
  // Coalesces concurrent connect attempts for the same key so we don't open N
  // duplicate TCP connections when N tool calls fire simultaneously.
  //
  // The ResolvedConfig is stored alongside the promise because the coalesced dial
  // runs with the FIRST caller's resolved: only that one's `hostVerifier` is ever
  // invoked, so only that one's `hostKeyRejection` side channel records why the
  // server's key was turned down. Waiters must report the failure from THAT resolved
  // rather than their own (whose verifier never ran and whose rejection is still
  // null), or one caller gets "the server offered an ed25519 key but known_hosts
  // has only ecdsa" while the other N-1 get generic environment diagnostics for the
  // very same failure.
  private pending = new Map<string, Inflight>();
  private idleTtlMs: number;
  private maxPoolSize: number;
  // Total number of successful connects ever made by this pool. Useful for
  // introspection and for tests that want to prove connection reuse.
  private _connectCount = 0;
  // Once drained, the pool stays drained — new acquires reject and any in-flight
  // factory closes the freshly-connected client instead of registering it.
  // Consumers must construct a new pool to use again.
  private drained = false;
  // Callers parked in waitForCapacity(), in `seq` (arrival) order. Every site that can free a
  // slot for a NEW key calls notifyCapacity(): an entry dropping to refCount 0 (it becomes
  // evictable), an entry leaving the map (markDead, idle expiry, retire), a dial failing without
  // registering, and drain(). A signal wakes ONE waiter, the first the capacity can serve, and
  // offerCapacity() re-offers whatever that waiter leaves unused (see handoffQueued).
  //
  // It used to wake every waiter. Each re-ran resolveConfig and the scrypt-backed key
  // fingerprint, then all but one found the pool full and re-parked: N waiters draining
  // through N releases cost O(N^2) synchronous key reads and KDF runs on the event loop.
  private capacityWaiters: CapacityWaiter[] = [];
  private nextWaiterSeq = 0;
  // A re-offer is queued. A woken waiter's retry takes its slot in the microtask that resumes
  // it (resolve is synchronous and admission reaches `pending.set` before any await), and that
  // reaction job is queued at the wake, so a re-offer queued right after it runs once the
  // retry has had its turn: capacity still free then went unused -- the waiter aborted, gave
  // up, joined or reused a connection, or its dial failed -- and goes to the next in line.
  // A caller that adds promise hops between the wake and its retry only makes the re-offer
  // early, which wakes one waiter too many (it loses the race and re-parks), never too few.
  private handoffQueued = false;
  // Entries withConnection pulled out of `entries` after a channel failed to open on them,
  // while other callers may still hold them. Out of the map, so no new acquire gets them
  // and the key redials; tracked here so release() still counts refs and ends the client
  // only when its LAST holder lets go. A channel-open refusal can come from a live
  // connection (sshd MaxSessions), and ending it at once would kill the other holders'
  // in-flight commands.
  private retired = new Map<Client, PoolEntry>();

  constructor(options?: PoolOptions) {
    this.idleTtlMs = validIdleTtlMs(options?.idleTtlMs);
    this.maxPoolSize = validMaxPoolSize(options?.maxPoolSize);
  }

  /**
   * Checks out a connection for `config`, dialing one if needed. Fails fast on a full pool
   * unless `options.waitForCapacityMs` is set, in which case the caller parks in line (FIFO)
   * and retries when a capacity signal reaches it, until it wins a slot or the budget is spent.
   * The wait is bounded, never a reservation: a woken caller can lose the slot to a fail-fast
   * caller and simply parks again, keeping its place, for whatever budget is left. The final
   * rejection carries the budget in its message.
   */
  async acquire(config: SSHConfig, options?: AcquireOptions): Promise<Client> {
    return (await this.acquireTracked(config, options)).client;
  }

  private async acquireTracked(config: SSHConfig, options?: AcquireOptions): Promise<Acquired> {
    const budgetMs = options?.waitForCapacityMs ?? 0;
    if (!(budgetMs > 0)) return this.acquireNow(config);
    const deadline = performance.now() + budgetMs;
    // Resolved and keyed ONCE for the whole wait: a retry is an admission on the same resolved
    // (poolKey memoizes on it), so a parked password-auth call does not re-read its key file or
    // re-run scrypt on every wake. acquireEntry already re-dials on one resolved (its dead-race
    // retry), and connectWithProxy resets the per-dial state on it (failedJumpHop).
    if (this.drained) throw new PoolDrainedError("ConnectionPool was drained");
    const pending = resolveOrDiagnose(config);
    const resolved = pending instanceof Promise ? await pending : pending;
    // Resolving may have awaited (the `ssh -G` warm-up), so a drain may have landed meanwhile.
    if (this.drained) throw new PoolDrainedError("ConnectionPool was drained");
    const key = poolKey(resolved);
    const seq = this.nextWaiterSeq++;
    for (;;) {
      try {
        return await this.admit(config, resolved);
      } catch (err: unknown) {
        if (!isPoolFullError(err)) throw err;
        const remaining = deadline - performance.now();
        if (remaining <= 0) throw new PoolFullError(this.maxPoolSize, budgetMs, err.slotsNeeded);
        // Resolves at once when the slots freed before we parked, when a capacity signal
        // reaches this caller, or when `remaining` runs out -- in which case the retry above is
        // the one final attempt (a slot can free right at the boundary) before the budget is
        // declared spent. `slotsNeeded` (a target plus its unpooled hops) keeps the park honest:
        // re-checking for one slot would wake at once and spin (see PoolFullError.slotsNeeded).
        await this.parkForCapacity(remaining, undefined, err.slotsNeeded, seq, key, refusedKeys.get(err));
      }
    }
  }

  // The fail-fast acquire: one admission check, one dial (or a join on an in-flight one).
  private async acquireNow(config: SSHConfig): Promise<Acquired> {
    // Checked BEFORE resolving: resolving can spawn `ssh -G`, and a fan-out's workers reach
    // here once per queued host after drain() wakes them -- paying a spawn per host there
    // would hold the shutdown behind them.
    // The in-loop check in acquireEntry still covers a drain that lands during the dial.
    if (this.drained) throw new PoolDrainedError("ConnectionPool was drained");
    const pending = resolveOrDiagnose(config);
    if (!(pending instanceof Promise)) return this.admit(config, pending);
    const resolved = await pending;
    // Resolving awaited (the `ssh -G` warm-up), so a drain may have landed meanwhile; the
    // in-loop check in acquireEntry would catch it too, but only after a needless admission.
    if (this.drained) throw new PoolDrainedError("ConnectionPool was drained");
    return this.admit(config, resolved);
  }

  // One admission attempt for an already-resolved config. Everything up to the dial's
  // `pending.set` runs synchronously in the caller's turn; the re-offer in offerCapacity()
  // relies on that to see whether a woken caller took its slot.
  private async admit(config: SSHConfig, resolved: ResolvedConfig): Promise<Acquired> {
    const {
      entry,
      reused,
      resolved: dialed,
    } = await this.acquireEntry(resolved, new Set(), (err, dialResolved) => {
      // A PoolFullError can come out of the dial itself: the ProxyJump hop this target needs
      // found no slot. It passes through undiagnosed so acquireTracked's capacity wait treats
      // it like any other full pool -- it is one.
      if (isPoolDrainedError(err) || isPoolFullError(err)) return err;
      // Deliberately the dial's resolved, not this caller's `resolved`: see the comment on
      // `pending`. Every waiter on one coalesced dial reports the same reason, because there
      // was only ever one dial to have a reason.
      return enhanceSshError(err, config.host, dialResolved);
    });
    return { client: entry.client, reused, resolved: dialed };
  }

  /**
   * One admission for an already-resolved config: the pooled entry, a join on its in-flight
   * dial, or a new dial. Shared by top-level acquires and by ProxyJump hops (hopSource), so a
   * hop is keyed, coalesced, capped, evicted and idle-expired by exactly the same rules as a
   * target. `visited` is the jump chain this dial sits under (empty for a top-level acquire),
   * passed through to connectWithProxy for its loop check. Takes a ref on the entry returned.
   */
  private async acquireEntry(
    resolved: ResolvedConfig,
    visited: ReadonlySet<string>,
    mapDialError: DialErrorMapper,
  ): Promise<AcquiredEntry> {
    const cc = resolved.connectConfig;
    // The key folds in the resolved auth material and the route (ProxyJump / ProxyCommand).
    // For a hop that route is the hop's OWN upstream chain, so two targets share a bastion
    // connection only when they would reach it with the same credentials the same way.
    const key = poolKey(resolved);

    // Bound the dead-race retry loop. In practice the loop exits on the first
    // iteration; the retry only fires when a connection dies between the time
    // `connectWithProxy` resolves and the time we bump refCount on its entry.
    // MAX_ACQUIRE_ATTEMPTS caps us against a pathological peer that accepts
    // then immediately closes every new connection.
    const MAX_ACQUIRE_ATTEMPTS = 3;
    let lastErr: unknown;
    for (let attempt = 0; attempt < MAX_ACQUIRE_ATTEMPTS; attempt++) {
      // Drain wins over any in-flight or queued acquire — pool is one-way.
      if (this.drained) {
        throw new PoolDrainedError("ConnectionPool was drained");
      }
      // Fast path: a mapped entry is live -- markDead removes an entry in the same call that
      // sees it die -- so bump its refcount and return it.
      const existing = this.entries.get(key);
      if (existing) {
        this.takeRef(existing);
        return { entry: existing, reused: true, resolved };
      }

      // Slow path: share a single in-flight connect across concurrent callers.
      let inflight = this.pending.get(key);
      if (!inflight) {
        // Eviction is only needed when we're about to create a new entry.
        //
        // In-flight dials count against the cap: `entries.set` only runs after
        // `connectWithProxy` resolves, so checking `entries.size` alone let N concurrent
        // acquires to N distinct hosts all pass and open N connections past the limit.
        // Same-key callers never reach this check (they join `pending` above), so a
        // shared dial does not reject its own waiters. No slot is counted twice: the
        // factory's `entries.set` and its `finally` `pending.delete` run in one
        // synchronous segment, and a failed dial runs only the delete, freeing its slot.
        if (this.entries.size + this.pending.size >= this.maxPoolSize) {
          // The route this dial will take is not known here (connectWithProxy resolves its
          // hops), so a routed target only steers AWAY from idle bastions: ending the one it
          // is about to reuse made its hop acquire redial it and evict a second entry.
          const victim = this.findEvictable(Boolean(resolved.proxyJump));
          if (!victim) {
            throw poolFullFor(this.maxPoolSize, [key]);
          }
          if (victim.idleTimer) clearTimeout(victim.idleTimer);
          victim.idleTimer = null;
          endQuietly(victim.client);
          this.entries.delete(victim.key);
          // No notifyCapacity() on eviction: this acquire takes the freed slot in the same
          // synchronous segment (pending.set in dial), so nothing opened up for anyone else.
        }
        inflight = this.dial(key, resolved, visited);
      }

      let client: Client;
      try {
        client = await inflight.promise;
      } catch (err: unknown) {
        // A capacity refusal from inside the dial came from a hop further up the chain. This
        // key's slot is needed on a retry too (the dial failed, so nothing is mapped for it),
        // so the count grows by one per level. A NEW error per level, never a mutation: every
        // joiner of this dial sees the same rejection object.
        if (isPoolFullError(err)) {
          const below = refusedKeys.get(err);
          throw await mapDialError(
            below
              ? poolFullFor(this.maxPoolSize, [...below, key])
              : new PoolFullError(this.maxPoolSize, undefined, err.slotsNeeded + 1),
            inflight.resolved,
          );
        }
        throw await mapDialError(err, inflight.resolved);
      }

      // NOTE: There is a narrow window between `connectWithProxy` resolving and
      // this refCount bump where the peer could send RST/FIN — `markDead` fires,
      // deletes the entry, and we end up here holding a dead client. In that
      // case fall through to the next loop iteration, which will dial again.
      const entry = this.entries.get(key);
      if (!entry || entry.client !== client) {
        lastErr = new Error("connection died before acquire could take a ref");
        continue;
      }
      this.takeRef(entry);
      // A joined in-flight dial counts as fresh too: it was dialed for this very burst.
      return { entry, reused: false, resolved: inflight.resolved };
    }
    // Names the target, not `key`: the auth fingerprint is internal and stays out of
    // anything that reaches a caller.
    throw new Error(
      `Failed to acquire SSH connection for ${cc.username}@${cc.host}:${cc.port} after ${MAX_ACQUIRE_ATTEMPTS} attempts: ${
        lastErr instanceof Error ? lastErr.message : String(lastErr)
      }`,
    );
  }

  // Starts the dial for `key` and records it in `pending` BEFORE the dial body runs.
  // connectWithProxy reaches a ProxyJump hop's acquire synchronously (no await before it), so
  // the hop's admission check runs inside this call: had the target's own slot not been in
  // `pending` yet, a target and its hop could both pass a cap with room for only one.
  private dial(key: string, resolved: ResolvedConfig, visited: ReadonlySet<string>): Inflight {
    // `resolved` is this caller's, and it is the one the dial runs with -- so it is also the
    // one whose hostVerifier writes the rejection. `promise` is filled in on the next line;
    // nothing reads it in between (runDial reaches no reader of `pending` before its first
    // await except a hop acquire, which looks the HOP's key up, never this one).
    const inflight = { resolved } as Inflight;
    this.pending.set(key, inflight);
    inflight.promise = this.runDial(key, inflight, visited);
    return inflight;
  }

  private async runDial(key: string, inflight: Inflight, visited: ReadonlySet<string>): Promise<Client> {
    const resolved = inflight.resolved;
    let registered = false;
    // The pooled hop the target ends up tunnelled through (the one adjacent to it; deeper hops
    // are linked by their own dials). Set by hopSource; left set if the dial later fails, which
    // is harmless -- connectWithProxy already released the ref on that path.
    let via: PoolEntry | undefined;
    const hopSource: JumpHopSource = {
      acquire: async (hopResolved, chain) => {
        const acquired = await this.acquireEntry(hopResolved, chain, (err, dialResolved) => {
          // A joined hop dial ran with the FIRST requester's hop config: its verifier wrote any
          // host-key rejection and its connectWithProxy recorded any deeper failed hop. This
          // requester's connectWithProxy reports from its own hop config, so copy both across;
          // the target-level mapper (acquireNow) does the diagnosing.
          if (dialResolved !== hopResolved) {
            const rejection = dialResolved.hostKeyRejection?.current;
            if (rejection && hopResolved.hostKeyRejection) hopResolved.hostKeyRejection.current = rejection;
            if (dialResolved.failedJumpHop) hopResolved.failedJumpHop = dialResolved.failedJumpHop;
          }
          return err;
        });
        via = acquired.entry;
        acquired.entry.servedAsHop = true;
        return acquired.entry.client;
      },
      release: (client) => this.release(client),
    };
    try {
      const client = await connectWithProxy(resolved, visited, hopSource);
      // If drain() ran while we were dialing, do not register this client
      // into the just-cleared map — close it and propagate a rejection so
      // the awaiting acquire() bails out instead of holding a phantom ref.
      // Invariant: the block from `if (this.drained)` through `this.entries.set(key, entry)`
      // MUST remain synchronous. Inserting an `await` between the drained check and the
      // entries.set would re-open the drain race this guard closes.
      if (this.drained) {
        // Ending a tunnelled client also releases its hop ref (connectWithProxy's close handler).
        endQuietly(client);
        throw new PoolDrainedError("ConnectionPool was drained while connecting");
      }
      this._connectCount++;
      const entry: PoolEntry = {
        client,
        key,
        refCount: 0,
        idleTimer: null,
        claimed: false,
        dead: false,
        dependents: new Set(),
        servedAsHop: false,
      };
      const markDead = () => this.markDead(entry);
      client.on("close", markDead);
      client.on("end", markDead);
      client.on("error", markDead);

      this.entries.set(key, entry);
      registered = true;
      if (via) {
        entry.via = via;
        via.dependents.add(entry);
        // The hop died after handing over its client: this target's forwarded channel died
        // with it. Pull it now; the caller sees it gone and redials (acquireEntry's retry).
        if (via.dead) {
          this.markDead(entry);
          endQuietly(client);
        }
      }
      return client;
    } finally {
      if (this.pending.get(key) === inflight) this.pending.delete(key);
      // A failed dial frees its slot outright. A successful one only moves it from
      // `pending` to `entries` (unclaimed, so not evictable until its first ref), so
      // waking waiters there would free nothing.
      if (!registered) this.notifyCapacity();
    }
  }

  // An entry's client closed, ended or errored: out of the map (if still mapped), and every
  // target tunnelled through it goes too -- their forwarded channels ran over this connection.
  private markDead(entry: PoolEntry): void {
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    if (this.entries.get(entry.key) === entry) {
      this.entries.delete(entry.key);
      this.notifyCapacity();
    }
    if (entry.dead) return;
    entry.dead = true;
    entry.via?.dependents.delete(entry);
    const dependents = [...entry.dependents];
    entry.dependents.clear();
    for (const dependent of dependents) {
      this.markDead(dependent);
      // Its close handler in connectWithProxy releases its ref on this (dead) hop.
      endQuietly(dependent.client);
    }
  }

  private takeRef(entry: PoolEntry): void {
    entry.refCount++;
    entry.claimed = true;
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
  }

  release(client: Client): void {
    for (const entry of this.entries.values()) {
      if (entry.client === client) {
        entry.refCount = Math.max(0, entry.refCount - 1);
        if (entry.refCount === 0) {
          // A second release of an already-idle entry lands here with the first timer
          // still armed. Re-arming without this clear orphans it: the orphan fires on
          // its own deadline and end()s + deletes whatever entry then holds entry.key
          // -- a live one, if the key was re-registered by a new dial. release() is
          // documented as always safe, so the double call must be a no-op for timers.
          if (entry.idleTimer) clearTimeout(entry.idleTimer);
          entry.idleTimer = setTimeout(() => {
            entry.idleTimer = null;
            // Only while the key still maps to THIS entry. Every path that unmaps an entry
            // clears its timer first, but should one ever miss, an unguarded delete would
            // unmap whatever now holds the key -- a fresh connection redialed under it. The
            // path that unmapped this entry owns its client: eviction and drain ended it,
            // markDead saw it die, and retire() leaves it to its remaining holders.
            if (this.entries.get(entry.key) !== entry) return;
            endQuietly(entry.client);
            this.entries.delete(entry.key);
            // Redundant under today's admission rule -- the entry was already evictable, so
            // the notify below (and waitForCapacity's re-check) covered anyone who could be
            // parked -- and kept so that every site removing an entry notifies, which is the
            // invariant a changed eviction rule would rely on.
            this.notifyCapacity();
          }, this.idleTtlMs);
          entry.idleTimer.unref();
          // An idle entry is evictable, so a new host fits from this point on.
          this.notifyCapacity();
        }
        return;
      }
    }
    const retired = this.retired.get(client);
    if (retired) {
      retired.refCount = Math.max(0, retired.refCount - 1);
      if (retired.refCount > 0) return;
      this.retired.delete(client);
      // Fall through: the last holder closes it.
    }
    // NOTE: The client was never pooled (or already evicted via markDead).
    // Close it directly so callers of `pool.release(client)` can treat release
    // as always safe, regardless of whether the entry is still tracked.
    endQuietly(client);
  }

  /**
   * `acquire()` + `fn` + `release()`, with the same optional bounded wait for a slot.
   *
   * Dead-connection retry: the fast path hands out a pooled client without a liveness probe,
   * and a peer that vanished silently is only caught by the keepalive (15s x 3). When `fn`'s
   * FIRST channel open on a REUSED client fails before the channel opened (see
   * `preChannelFailureClient` in ssh.ts), nothing reached the remote, so the entry is retired
   * and `fn` runs once more on a fresh dial. Never retried: a failure after a channel opened
   * (the command may have run; ssh_exec / ssh_write_file / ssh_delete are not idempotent), a
   * failure after an earlier channel op in the same `fn`, a client this call dialed itself,
   * and the retry itself. A pre-channel failure that is not retried is diagnosed like a
   * connect failure.
   */
  async withConnection<T>(config: SSHConfig, fn: (client: Client) => Promise<T>, options?: AcquireOptions): Promise<T> {
    const first = await this.acquireTracked(config, options);
    // Counts THIS call's opens only (see countChannelOpens in ssh.ts): concurrent holders of
    // the same client open channels of their own, and those never ran anything for this call.
    const counter: ChannelOpenCounter = { opens: 0 };
    try {
      return await countChannelOpens(counter, () => fn(first.client));
    } catch (err: unknown) {
      const retryable =
        first.reused &&
        preChannelFailureClient(err) === first.client &&
        // Exactly one open attempted by this fn: the failing one. More means an earlier op
        // of this call already ran on the remote, so repeating fn is not provably safe.
        counter.opens === 1;
      if (!retryable) throw await this.diagnosePreChannel(err, config, first);
      // Out of the map BEFORE the finally's release, so that release ends it (or leaves it
      // to the other holders) instead of parking it idle for the next caller to trip on.
      this.retire(first.client);
    } finally {
      this.release(first.client);
    }

    const second = await this.acquireTracked(config, options);
    try {
      // No scope of its own: the retry is never retried, and its opens already land in the
      // caller's scope (an enclosing withConnection's counter), which is what that one needs.
      return await fn(second.client);
    } catch (err: unknown) {
      throw await this.diagnosePreChannel(err, config, second);
    } finally {
      this.release(second.client);
    }
  }

  // A connection that could not open a channel is an SSH failure, so it gets the same
  // diagnostics a failed dial does. Anything else from `fn` (a non-zero exit is not even an
  // error; a timeout, an SFTP status) is the operation's own result and passes through.
  private async diagnosePreChannel(err: unknown, config: SSHConfig, acquired: Acquired): Promise<unknown> {
    if (preChannelFailureClient(err) !== acquired.client) return err;
    return enhanceSshError(err, config.host, acquired.resolved);
  }

  // Moves `client`'s entry from `entries` to `retired` (see the field). A no-op when
  // markDead already removed it, which is the usual case for a connection that closed.
  private retire(client: Client): void {
    for (const entry of this.entries.values()) {
      if (entry.client !== client) continue;
      if (entry.idleTimer) {
        clearTimeout(entry.idleTimer);
        entry.idleTimer = null;
      }
      this.entries.delete(entry.key);
      this.retired.set(client, entry);
      this.notifyCapacity();
      return;
    }
  }

  drain(): void {
    // Set drained first so any in-flight factory checks it AFTER its connect
    // resolves and discards the client instead of registering into the cleared map.
    this.drained = true;
    for (const entry of this.entries.values()) {
      if (entry.idleTimer) {
        clearTimeout(entry.idleTimer);
        entry.idleTimer = null;
      }
      endQuietly(entry.client);
    }
    this.entries.clear();
    for (const client of this.retired.keys()) endQuietly(client);
    this.retired.clear();
    this.pending.clear();
    // Parked callers must not sit out their timeout against a pool that will never free a
    // slot: wake them (all of them, see notifyCapacity), and their retry sees the drained pool
    // and rejects.
    this.notifyCapacity();
  }

  /**
   * Parks until the pool's capacity may have changed, for a caller whose `acquire()` just
   * rejected with a {@link PoolFullError} and that would rather wait than fail. This is the
   * primitive behind `acquire()`'s `waitForCapacityMs` option; a bare `acquire()` never waits.
   *
   * Resolves `true` when a slot may be free (woken by a release, an entry closing or expiring,
   * a failed dial, or `drain()`), or at once if a new host would fit right now or the pool is
   * already drained. Resolves `false` after `timeoutMs` with nothing having changed. Never
   * rejects. A `true` is a hint, not a reservation: another caller can take the slot first,
   * so retry `acquire()` and wait again on another `PoolFullError`. The timer is cleared on
   * wake and unref'd, so a parked caller never holds the process open.
   *
   * Aborting `signal` ends the park early with `false`, as if the timer had run out; an
   * already-aborted signal resolves `false` without parking, unless the pool is drained or a
   * new host would fit right now. A wake that lands first still resolves `true`. A caller that
   * gives up on its own (`ssh_multi_exec` declaring the call starved) aborts rather than racing
   * this promise against another: the race would add a promise hop to every wake.
   *
   * Waiters are served in arrival order, one per capacity signal: a signal wakes the first
   * parked caller the freed capacity fits, and if that caller leaves it unused (it gives up,
   * or its retry needs no new slot or fails) it is offered to the next. A caller that timed
   * out or aborted has already left the line, so no signal is spent on it. So a `true`
   * means it is this caller's turn; retry `acquire()` right away, in the same turn, or the
   * slot is passed on.
   *
   * `slots` is how many new connections the caller needs: pass the rejection's
   * {@link PoolFullError.slotsNeeded} (more than 1 for a target behind a bastion that is not
   * pooled yet). A caller is woken only once that many fit, both at the at-once re-check and
   * on a signal, so one that needs two is not woken (and does not spin) while one is free; the
   * single slot goes to a later caller that needs only one.
   *
   * Prefer passing the {@link PoolFullError} itself as `slots`: the pool then knows which keys
   * the refusal counted and re-counts them against the pool as it is when a signal lands, so a
   * hop another caller has pooled since costs nothing. A bare number is trusted as-is, and
   * goes stale once that hop is pooled: the caller would sit out its timeout with the one
   * slot it now needs free.
   */
  waitForCapacity(timeoutMs: number, signal?: AbortSignal, slots: number | PoolFullError = 1): Promise<boolean> {
    const seq = this.nextWaiterSeq++;
    if (typeof slots === "number") return this.parkForCapacity(timeoutMs, signal, slots, seq);
    return this.parkForCapacity(timeoutMs, signal, slots.slotsNeeded, seq, undefined, refusedKeys.get(slots));
  }

  // waitForCapacity() with the place in line (`seq`) and, for the pool's own waits, the pool
  // key the caller will retry with (see CapacityWaiter).
  private parkForCapacity(
    timeoutMs: number,
    signal: AbortSignal | undefined,
    slots: number,
    seq: number,
    key?: string,
    needs?: readonly string[],
  ): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const settle = (woken: boolean) => {
        if (timer !== undefined) clearTimeout(timer);
        // Out of the line, so a waiter that timed out or aborted is never the one a later
        // signal is spent on: offerCapacity() only ever wakes a waiter still in it.
        const at = this.capacityWaiters.indexOf(waiter);
        if (at !== -1) this.capacityWaiters.splice(at, 1);
        signal?.removeEventListener("abort", abort);
        resolve(woken);
      };
      // Resolved synchronously from notifyCapacity(), with no extra promise hop: a waiter's
      // continuation must be queued before the releasing caller's own, which is what puts a
      // single-host call next in line inside a fan-out.
      const wake = () => settle(true);
      const abort = () => settle(false);
      const waiter: CapacityWaiter = { seq, slots, key, needs, wake };
      // Inserted by `seq`, not appended: a re-park keeps the place of the acquire's first park.
      let at = this.capacityWaiters.length;
      while (at > 0 && this.capacityWaiters[at - 1].seq > seq) at--;
      this.capacityWaiters.splice(at, 0, waiter);
      if (this.drained) {
        wake();
        return;
      }
      // Re-check AFTER registering. The caller's acquire() rejected some microtasks before
      // this call, and a slot freed in between notified nobody; without this check the
      // caller would sleep through capacity that is already there. The same test a signal
      // applies (canServe), so a waiter is never parked in a state a signal would wake it from.
      if (this.canServe(waiter, this.freeSlots())) {
        wake();
        return;
      }
      if (!(timeoutMs > 0) || signal?.aborted) {
        abort();
        return;
      }
      timer = setTimeout(abort, Math.min(timeoutMs, MAX_TIMER_MS));
      timer.unref();
      signal?.addEventListener("abort", abort, { once: true });
    });
  }

  // The eviction rule: the first entry (insertion order) that isEvictable() accepts. Both
  // acquireEntry()'s eviction and freeSlots() use that one predicate, so a capacity wait's
  // re-check can never disagree with what an acquire would actually evict -- the preference
  // below changes WHICH evictable entry goes, never whether one can.
  //
  // `sparePastHops`, for an admission routed through ProxyJump: take the first evictable
  // entry that has never carried a target, and an idle bastion only when nothing else is
  // evictable. The route is resolved later, inside the dial, so this cannot know which
  // bastion the target needs; an idle entry that served as a hop is the likeliest one, and
  // evicting it is what made the hop acquire redial it and evict a second entry.
  private findEvictable(sparePastHops = false): PoolEntry | undefined {
    let pastHop: PoolEntry | undefined;
    for (const e of this.entries.values()) {
      if (!isEvictable(e)) continue;
      if (!sparePastHops || !e.servedAsHop) return e;
      pastHop ??= e;
    }
    return pastHop;
  }

  // acquireEntry()'s admission test as a count: how many new keys fit right now, free room
  // under the cap plus every entry an acquire could evict. Taken once per offer, not once per
  // waiter scanned.
  private freeSlots(): number {
    let free = this.maxPoolSize - (this.entries.size + this.pending.size);
    for (const e of this.entries.values()) if (isEvictable(e)) free++;
    return free;
  }

  // Whether `waiter`'s retry would get past admission: enough new slots for it, or (when its
  // key is known) a pooled entry or in-flight dial on that key, which it reuses or joins
  // without taking a slot -- capacity no signal announces, since registering a dial frees
  // nothing.
  //
  // With `needs` known, the slot count is taken from the pool as it is NOW: a hop someone else
  // has pooled or is dialing since this waiter's refusal costs it nothing (it reuses or joins
  // it). Re-counting cannot cycle the offer chain: a retry that still fails re-parks with the
  // keys of its new refusal, re-counted at the at-once re-check, and stays parked only when
  // they do not fit. The count is a lower bound -- a hop beyond the level that was refused was
  // never reached, so it is not in `needs` -- the same bound `slotsNeeded` always had.
  private canServe(waiter: CapacityWaiter, free: number): boolean {
    if (waiter.key !== undefined && (this.entries.has(waiter.key) || this.pending.has(waiter.key))) return true;
    if (!waiter.needs) return waiter.slots <= free;
    let need = 0;
    let room = free;
    for (const k of waiter.needs) {
      if (this.pending.has(k)) continue;
      const pooled = this.entries.get(k);
      if (pooled === undefined) need++;
      // An idle entry this waiter will REUSE is not a slot it can also evict: freeSlots()
      // counted it as free, so take it back out.
      else if (isEvictable(pooled)) room--;
    }
    return need <= room;
  }

  private notifyCapacity(): void {
    if (this.capacityWaiters.length === 0) return;
    if (this.drained) {
      // Nothing will ever free again: every waiter is woken, and its retry rejects.
      for (const waiter of [...this.capacityWaiters]) waiter.wake();
      return;
    }
    this.offerCapacity();
  }

  // Wakes the first waiter in line that the pool can serve now, if any, and queues a re-offer
  // for whatever capacity that waiter leaves unused (see handoffQueued). The chain ends when no
  // waiter left in line can be served: every wake removes a waiter, and one that loses its
  // retry re-parks only in a state canServe() rejects (the at-once re-check), so the chain
  // cannot cycle on microtasks.
  private offerCapacity(): void {
    if (this.capacityWaiters.length === 0) return;
    const free = this.freeSlots();
    const next = this.capacityWaiters.find((w) => this.canServe(w, free));
    if (!next) return;
    next.wake();
    if (this.capacityWaiters.length === 0 || this.handoffQueued) return;
    this.handoffQueued = true;
    queueMicrotask(() => {
      this.handoffQueued = false;
      this.offerCapacity();
    });
  }

  get size(): number {
    return this.entries.size;
  }

  /** The connection cap (`maxPoolSize`), counting pooled entries plus in-flight dials. */
  get maxSize(): number {
    return this.maxPoolSize;
  }

  get stats(): { active: number; idle: number } {
    let active = 0;
    let idle = 0;
    for (const entry of this.entries.values()) {
      if (entry.refCount > 0) active++;
      else idle++;
    }
    return { active, idle };
  }

  /** Total number of successful SSH connects made by this pool since construction. */
  get connectCount(): number {
    return this._connectCount;
  }
}
