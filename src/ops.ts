import type { Client } from "ssh2";
import { type ConnectionPool, isPoolFullError, PoolFullError } from "./pool.js";
import { exec } from "./ssh.js";

// POSIX single-quote wrapping: `'` becomes `'\''` (close, escaped quote, reopen) and nothing
// else is touched. Exported (and re-exported by server.ts) so tools.ts can build the
// `KEY='value'` env prefix for ssh_exec. That prefix is POSIX assignment syntax to begin
// with, and its exact shape is what documented command-policy patterns match (README's
// `'(?:[^']|'\\'')*'` value group, in the whitelist example and in the `rm` blacklist that
// skips env prefixes), so this output is deliberately left as it is: escaping `\` here too
// would make a value containing a backslash slip past that blacklist entry.
//
// NOT safe for an operand that may reach a non-POSIX login shell: fish reads `\'` and `\\`
// as escapes INSIDE single quotes. ops.ts's own operands use shellQuoteAnyShell.
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

// Single-quote wrapping for a remote login shell of unknown flavor -- what every find / tail /
// service-status operand goes through. Both characters that can mean something inside single
// quotes are moved OUTSIDE them: `'` becomes `'\''` and `\` becomes `'\\'` (close the quote,
// an unquoted escaped backslash, reopen). POSIX sh gives `\` no meaning inside single quotes,
// but fish reads `\'` and `\\` there as escapes: with only `'` handled, ssh_tail's grep value
// `x\' ; echo INJECTED #` became `'x\'\'' ; echo INJECTED #'`, one literal word to sh but
// `x''` plus a second command to fish, and a value ending in `\` left the quote open. An
// unquoted `\\` is one backslash in sh, bash, zsh, fish and csh alike, so no run inside the
// quotes ever holds a backslash. A value with no `\` is quoted exactly as shellQuote quotes
// it. Still not covered: a newline inside the value under csh/tcsh, which rejects it within
// quotes (an error, not an injection).
export function shellQuoteAnyShell(s: string): string {
  return `'${s.replace(/['\\]/g, (c) => (c === "'" ? "'\\''" : "'\\\\'"))}'`;
}

// shellQuoteAnyShell for a remote PATH operand that may start with the current user's `~`. A
// fully quoted `'~/app.log'` reaches the remote literally (`tail: cannot open '~/app.log'`), so a
// leading `~` or `~/` is rewritten to "$HOME": double-quoted, so the remote shell expands it
// without word-splitting a home containing spaces, with the rest still single-quoted.
//
// Only the current user's spelling is expanded -- the same rule as expandTilde (ssh.ts).
// `~alice/x` and `~backup.log` stay quoted literals: the remote's own "No such file" then
// names exactly what was passed, rather than us guessing at another user's home.
//
// "$HOME", not "${HOME:?}": the command runs in the remote user's login shell, which need not
// be POSIX (csh, fish), and `${VAR:?}` is a syntax error there while "$HOME" works in all of
// them. sshd sets HOME from the passwd entry, so an empty HOME is a broken account; even
// then the result is a read of `/rest` by a read-only tool (find, tail), not a mutation.
//
// Callers that defuse a leading `-` must test the RAW path, not this output: a `~/` path
// becomes `"$HOME"/...`, which never starts with `-` as the remote command sees it.
export function quoteRemotePath(path: string): string {
  if (path === "~") return '"$HOME"';
  if (path.startsWith("~/")) return `"$HOME"/${shellQuoteAnyShell(path.slice(2))}`;
  return shellQuoteAnyShell(path);
}

// --- Multi-host execution ---

export interface MultiExecResult {
  host: string;
  stdout: string;
  stderr: string;
  code: number;
  /**
   * Signal name, SIG-prefixed as ssh2 reports it (e.g. "SIGTERM"), when the remote channel
   * closed via signal instead of exit -- mirrors ExecResult.signal (src/ssh.ts). A
   * signal-killed command reports `code: -1`, the same sentinel exec() uses for "no exit
   * code", so without the signal name a caller cannot tell "the remote was killed" from
   * "the channel died". ssh_exec already surfaces it; this field is what lets
   * ssh_multi_exec do the same instead of printing a bare `[exit code: -1]`.
   */
  signal?: string;
  error?: string;
}

export interface MultiExecHost {
  host: string;
  port?: number;
  username?: string;
  privateKeyPath?: string;
  password?: string;
}

export async function multiExec(
  pool: ConnectionPool,
  hosts: MultiExecHost[],
  command: string,
  timeoutMs = 30000,
): Promise<MultiExecResult[]> {
  // Run at most `pool.maxSize` hosts at once. The pool counts in-flight dials against its
  // cap, so firing every host at once would fail everything past the cap with "Connection
  // pool is full". A worker releases its connection (it goes idle) before taking the next
  // host, and the pool evicts that idle entry for the new one, so a fan-out wider than the
  // cap works through the rest as slots free up. A pool-like object with no usable `maxSize`
  // runs unbounded.
  const cap: unknown = (pool as Partial<Pick<ConnectionPool, "maxSize">>).maxSize;
  const limit = typeof cap === "number" && cap >= 1 ? Math.min(hosts.length, Math.floor(cap)) : hosts.length;

  // The pool is shared by every tool, so pacing our OWN workers to the cap is not enough:
  // slots held by other calls (a concurrent ssh_multi_exec, a long ssh_exec) make our
  // acquires reject with PoolFullError. That rejection is backpressure, not a host failure:
  // recording it and moving on used to fail the rest of the queue within microtasks, because
  // every following host was rejected the same way. So a capacity rejection -- and only
  // that; connect and exec errors are recorded as before -- parks the worker on the pool
  // (`waitForCapacity`) and retries the SAME host on every capacity signal. The worker parks
  // here rather than inside `withConnection` so the call can see which of its workers are
  // parked, which the starvation rule below depends on.
  //
  // Starvation rule. The call is declared starved -- the host whose wait ran out records
  // "Connection pool is full", and every host still queued records the same error at once
  // without being attempted -- only when BOTH hold:
  //   1. a full `timeoutMs` has passed since the call's last progress -- the last time any
  //      of its hosts was handed a slot or gave one back (a host finishing, a failed dial
  //      included).
  //   2. none of the call's own hosts holds a slot: every OTHER worker still taking hosts
  //      from the queue is parked on the pool, so none is dialing, joining a dial, or inside
  //      its command. Workers leave the loop when the queue empties, so this compares the
  //      parked count against the workers still in the loop (`running`), not against `limit`.
  // A parked worker waits out what is left of the budget. When it runs out while an own host
  // still holds a slot, the worker parks again for a full `timeoutMs`, as often as it takes:
  // that slot is bounded (a dial by ssh2's readyTimeout on each handshake and, through a
  // ProxyJump, by the jump client's keepalive on the channel-open; a command by exec()'s own
  // `timeoutMs` plus teardown), and its release or failed dial is a capacity signal that
  // wakes the worker to retry at once. Every wait is a real timed park of at least 1ms,
  // never a retry spin. Without rule 2 a call raced its own hosts: a host stamps progress
  // when its fn starts, BEFORE exec() arms its timer, so a sibling parked behind it ran out
  // of budget at the moment that slot came back; and a dial slower than `timeoutMs` stamps
  // nothing until it connects, so a slow first wave starved the call at one timeout flat.
  //
  // Trade-off, made deliberately: the budget is one for the whole call, not per host. A
  // per-host budget let a call whose slots freed only after 2.5x timeout still complete its
  // later hosts -- at the cost of a starved 40-host call settling only after
  // ceil(40 / cap) timeouts (10s at cap 4, timeout 1s), each host waiting its own full budget
  // in turn.
  let lastProgressAt = performance.now();
  // Once set, the call is starved: every host still queued reports this without a dial.
  let starvedError: string | undefined;
  // Aborted with the verdict, so every park of this call ends at once (see the starved branch).
  const starvation = new AbortController();
  // Workers still taking hosts from the queue, and how many of them are parked on the pool.
  // A running worker that is not parked holds a slot, or is a few microtasks from taking or
  // being refused one (see rule 2 above).
  let running = 0;
  let parked = 0;
  const canWait = typeof (pool as Partial<Pick<ConnectionPool, "waitForCapacity">>).waitForCapacity === "function";
  // Written as `>= 1` so a NaN or sub-millisecond timeout still parks for a real 1ms.
  // biome-ignore lint/complexity/useMathMinMax: Math.max(NaN, 1) is NaN; the ternary maps NaN to 1.
  const freshBudgetMs = timeoutMs >= 1 ? timeoutMs : 1;

  const errorResult = (host: string, error: string): MultiExecResult => ({
    host,
    stdout: "",
    stderr: "",
    code: -1,
    error,
  });

  const runHost = async (hostConfig: MultiExecHost): Promise<MultiExecResult> => {
    for (;;) {
      if (starvedError !== undefined) return errorResult(hostConfig.host, starvedError);
      let rejection: PoolFullError;
      try {
        return await pool.withConnection(hostConfig, async (client) => {
          lastProgressAt = performance.now(); // a slot was granted: progress
          try {
            const result = await exec(client, command, timeoutMs);
            // Spreading the whole ExecResult carries `signal` (and the truncation flags) through
            // per-host without re-listing every field; `signal` is declared on MultiExecResult so
            // the ssh_multi_exec formatter can actually see it.
            return { host: hostConfig.host, ...result };
          } finally {
            // A slot is about to be given back: progress too, or a worker coming off a
            // command longer than `timeoutMs` would read the call as starved the moment a
            // foreign caller won the slot it just released.
            lastProgressAt = performance.now();
          }
        });
      } catch (reason: unknown) {
        if (!isPoolFullError(reason)) {
          // The host is finished. A failed dial gave its slot back, which is progress (rule 1):
          // without the stamp a parked sibling would find the budget spent the moment it lost
          // that slot to another caller.
          lastProgressAt = performance.now();
          return errorResult(hostConfig.host, reason instanceof Error ? reason.message : String(reason));
        }
        // A pool-like with no `waitForCapacity` cannot be waited on, and retrying against it
        // would spin, so its capacity rejection is recorded at once like any other error.
        if (!canWait) return errorResult(hostConfig.host, reason.message);
        rejection = reason;
      }

      // Park until a capacity signal (then retry the same host) or until the call is starved.
      for (;;) {
        if (starvedError !== undefined) return errorResult(hostConfig.host, starvedError);
        const remaining = lastProgressAt + timeoutMs - performance.now();
        let waitMs: number;
        if (remaining > 0) {
          waitMs = Math.ceil(remaining); // rule 1 not met yet: wait out the rest of the budget
        } else if (running - parked > 1) {
          // Rule 2 not met: some other worker of this call (this one is running, not parked)
          // holds a slot. Its release or failed dial wakes this park.
          waitMs = freshBudgetMs;
        } else {
          // Starved. The pool's suffix would name only this wait; report the call-level bound
          // instead, the same text for every host.
          starvedError ??= new PoolFullError(rejection.maxPoolSize, timeoutMs).message;
          // End the call's other parks now. A sibling that re-parked for a fresh budget in the
          // same turn -- counted as holding a slot while it was still between its rejection and
          // its park -- would otherwise sit out that whole timer, since nothing in the pool
          // changed to wake it, and the call would settle one `timeoutMs` after the verdict.
          starvation.abort();
          return errorResult(hostConfig.host, starvedError);
        }
        parked++;
        let woken: boolean;
        try {
          // The rejection itself, not just its `slotsNeeded`: a host behind an unpooled bastion
          // needs a slot for the hop too (a park that re-checked for one would wake at once and
          // spin on microtasks), and passing the error lets the pool re-count that need once a
          // sibling pools the hop -- a bare count would go stale and leave this host parked
          // with the one slot it now needs free.
          woken = await pool.waitForCapacity(waitMs, starvation.signal, rejection);
        } finally {
          parked--;
        }
        if (woken) break;
        // Timed out with no capacity signal: no slot freed for a new host since this worker
        // parked (every site that frees one notifies, and the wait re-checks when it parks), so
        // re-apply the rule without another pool call.
      }
    }
  };

  const results = new Array<MultiExecResult>(hosts.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    running++;
    try {
      while (next < hosts.length) {
        const i = next++;
        results[i] = await runHost(hosts[i]);
      }
    } finally {
      running--;
    }
  };

  await Promise.all(Array.from({ length: limit }, worker));
  return results;
}

// --- Remote file search ---

export interface FindOptions {
  path: string;
  name?: string;
  type?: "f" | "d" | "l";
  maxdepth?: number;
  minsize?: string;
  maxsize?: string;
  newer?: string;
}

// Accepted size units, in find's own spelling: c=bytes, w=2-byte words, b=512-byte blocks
// (the default with no unit), k=kibibytes, M=mebibytes, G=gibibytes. The value never reaches
// find in that spelling: findSizePredicate converts it to exact bytes (`c`), the one unit
// GNU and BSD/macOS find both read without rounding (BSD has no w or b suffix at all).
// Keep the operator-facing strings below in sync with this character class.
const VALID_FIND_SIZE = /^(\d+)([cwbkMG]?)$/;

const FIND_SIZE_UNIT_BYTES: Readonly<Record<string, bigint>> = {
  "": 512n,
  c: 1n,
  w: 2n,
  b: 512n,
  k: 1024n,
  M: 1024n ** 2n,
  G: 1024n ** 3n,
};

// The `-size` operand for an INCLUSIVE bound, in bytes, or null for no bound at all.
// Passing `-size -10M` through made find round each file's size UP to whole MiB before
// comparing, so `-1M` matched only empty files and `-10M` stopped at 9 MiB (measured, GNU
// findutils 4.11.0): a "maximum" that silently dropped files at and under it. With bytes
// there is nothing to round: `+<n-1>c` is "at least n bytes", `-<n+1>c` "at most n bytes".
// BigInt, so a digit string past 2^53 still converts exactly. A minimum of 0 is no bound.
function findSizePredicate(value: string, bound: "min" | "max"): string | null {
  const m = VALID_FIND_SIZE.exec(value);
  if (!m) throw new Error(`Invalid ${bound}size format: "${value}"`); // unreachable: validated by the caller
  const bytes = BigInt(m[1]) * FIND_SIZE_UNIT_BYTES[m[2]];
  if (bound === "max") return `-${bytes + 1n}c`;
  return bytes === 0n ? null : `+${bytes - 1n}c`;
}

// How a remote command ended, for an error with nothing on stderr to quote.
function describeExit(what: string, result: { code: number; signal?: string }): string {
  return result.signal ? `${what} was killed by signal ${result.signal}` : `${what} exited with status ${result.code}`;
}

// find's expression operators that do NOT start with `-`. Both GNU and BSD match these as
// operators only when the operand is EXACTLY the token, so the set is exact-match, not a
// leading-character class: `(archive)/2024` and `!important` are already read as paths and
// must stay untouched.
const FIND_EXPRESSION_TOKENS = new Set(["(", ")", "!", ","]);

const VALID_FIND_TYPES = new Set(["f", "d", "l"]);

// find() and tail() are exported library API, so the TypeScript types on their arguments are
// not enforced at runtime: a JS caller can hand `type` or `maxdepth` any value. Every
// argument that is not free text is therefore checked here against an exact shape, so a bad
// value fails with a clear error instead of reaching the remote shell.
function isNonNegativeInteger(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

export async function find(client: Client, options: FindOptions, timeoutMs = 30000): Promise<string[]> {
  if (options.type !== undefined && !VALID_FIND_TYPES.has(options.type)) {
    throw new Error(`Invalid type: "${String(options.type)}". Expected one of: f (file), d (directory), l (symlink)`);
  }
  if (options.maxdepth !== undefined && !isNonNegativeInteger(options.maxdepth)) {
    throw new Error(`Invalid maxdepth: ${String(options.maxdepth)}. Expected a non-negative integer`);
  }
  if (options.minsize !== undefined && typeof options.minsize !== "string") {
    throw new Error('Invalid minsize: expected a string such as "1M" or "100k"');
  }
  if (options.maxsize !== undefined && typeof options.maxsize !== "string") {
    throw new Error('Invalid maxsize: expected a string such as "10M" or "500k"');
  }
  if (options.minsize && !VALID_FIND_SIZE.test(options.minsize)) {
    throw new Error(
      `Invalid minsize format: "${options.minsize}". Expected: digits followed by optional c/w/b/k/M/G (e.g. "1M", "100k")`,
    );
  }
  if (options.maxsize && !VALID_FIND_SIZE.test(options.maxsize)) {
    throw new Error(
      `Invalid maxsize format: "${options.maxsize}". Expected: digits followed by optional c/w/b/k/M/G (e.g. "10M", "500k")`,
    );
  }

  // Two kinds of path operand get reparsed by find's own argument grammar instead of being
  // treated as a path: one starting with `-` (read as an option), and one that is exactly an
  // expression operator -- `(`, `)`, `!` or `,` -- none of which start with `-`. `find '('`
  // fails with "find: paths must precede expression", which surfaces below as a stderr throw.
  // Quoting alone doesn't help either case -- it only blocks shell-level injection; the
  // operand still reaches find intact.
  //
  // `find -- <path>` fixes both on GNU findutils but is NOT portable: `--` is a GNU
  // extension, and BSD/macOS find treats it as a literal path operand, so the command breaks
  // against a BSD remote. Same reasoning as the VALID_FIND_SIZE set above -- the remote's
  // find implementation is not known ahead of time, so only use what both flavors accept.
  //
  // `./`-prefixing is understood identically by every find implementation: `./-rf` and `./(`
  // are unambiguously path operands, not a flag or an operator. The rewrite is deliberately
  // narrow -- a leading `-`, or an operand that is exactly one of the four operator tokens.
  // Every other path is passed through untouched, so ordinary absolute and relative paths
  // (and the printed results for them) are unchanged.
  const defuseFindOperand = (p: string): string => (p.startsWith("-") || FIND_EXPRESSION_TOKENS.has(p) ? `./${p}` : p);
  //
  // A leading `~` is expanded remotely (quoteRemotePath); `~...` never matches the defusal
  // tests above, so the two never interact.
  const args: string[] = [quoteRemotePath(defuseFindOperand(options.path))];

  // Every operand is quoted, the validated ones included: validation is what gives a bad
  // value a clear error, quoting is what keeps the shell out of it even if a check is ever
  // loosened.
  if (options.maxdepth !== undefined) args.push("-maxdepth", shellQuoteAnyShell(String(options.maxdepth)));
  if (options.type) args.push("-type", shellQuoteAnyShell(options.type));
  if (options.name) args.push("-name", shellQuoteAnyShell(options.name));
  const minPredicate = options.minsize ? findSizePredicate(options.minsize, "min") : null;
  if (minPredicate) args.push("-size", shellQuoteAnyShell(minPredicate));
  const maxPredicate = options.maxsize ? findSizePredicate(options.maxsize, "max") : null;
  if (maxPredicate) args.push("-size", shellQuoteAnyShell(maxPredicate));
  // Same `./`-defusing as the path operand above (the reasoning lives there). Measured on
  // GNU findutils 4.10.0: an -newer operand is consumed as a path either way, but a bare
  // leading-dash token sits in the same position find parses predicates, so `./` removes
  // the ambiguity for every find flavor without changing behavior -- with the file present
  // both forms reference it identically, and both fail with "No such file or directory".
  if (options.newer) args.push("-newer", quoteRemotePath(defuseFindOperand(options.newer)));

  const command = `find ${args.join(" ")}`;
  const result = await exec(client, command, timeoutMs);

  // With no output, the EXIT STATUS decides: find exits 0 for "nothing matched" and non-zero
  // for "path doesn't exist" / "permission denied", and only then is stderr the error. stderr
  // alone is not failure: a login shell's rc file (stty on a non-tty) writes there on every
  // exec, and an empty result used to throw that noise as find's error. Partial errors (some
  // subtrees denied, others readable) still return the readable results -- stderr is
  // dropped in that case.
  if (!result.stdout.trim() && result.code !== 0) {
    throw new Error(result.stderr.trim() || describeExit("find", result));
  }

  return result.stdout.split("\n").filter(Boolean);
}

// --- Log tailing ---

export async function tail(
  client: Client,
  path: string,
  lines = 100,
  grep?: string,
  timeoutMs = 30000,
): Promise<string> {
  if (!isNonNegativeInteger(lines) || lines === 0) {
    throw new Error(`Invalid lines: ${String(lines)}. Expected a positive integer`);
  }
  // `--` so a path starting with `-` isn't parsed as a tail flag. A leading `~` is expanded
  // by the remote shell (quoteRemotePath).
  let command = `tail -n ${lines} -- ${quoteRemotePath(path)}`;
  if (grep) {
    // `-e PATTERN` so a grep pattern starting with `-` isn't parsed as a flag.
    command += ` | grep -i -e ${shellQuoteAnyShell(grep)}`;
  }

  const result = await exec(client, command, timeoutMs);
  // Surface real errors (file missing, permission denied, a bad grep pattern) -- but only
  // when there is no output, matching find(). stdout is returned as-is otherwise and stderr
  // dropped: a login shell's rc file (stty on a non-tty) or a GNU grep "stray \" warning
  // writes there while the real lines arrive on stdout.
  //
  // With no output, stderr alone is still not failure -- that same rc noise arrives with an
  // empty file or a grep that matched nothing, and used to be thrown as the error. The exit
  // status decides instead. Without grep it is tail's own. With grep it is grep's, the last
  // command of the pipeline in every shell: 0/1 is "matched" / "no match", 2+ an error. A
  // failing tail feeds grep empty input, so grep exits 1 then, and tail's own message --
  // `tail: ...`, its program name, not translated -- is what tells the two apart. The
  // pipeline is not restructured to report tail's status instead: `{ ...; }` and `pipefail`
  // do not exist in csh or fish.
  const stderr = result.stderr.trim();
  const failed = grep ? result.code !== 0 && (result.code !== 1 || /^tail: /m.test(stderr)) : result.code !== 0;
  if (!result.stdout.trim() && failed) {
    throw new Error(stderr || describeExit(grep ? "tail | grep" : "tail", result));
  }
  return result.stdout;
}

// --- Service status ---

export interface ServiceStatus {
  name: string;
  active: boolean;
  status: string;
  description?: string;
  since?: string;
  pid?: number;
  raw: string;
  /**
   * True when systemctl could not report on the unit at all: no `Active:` line
   * parseable AND non-zero exit. Typical causes: typo'd unit name, unit file
   * doesn't exist, systemd unreachable. Distinct from "service exists but is
   * stopped" (active=false but unknown=false).
   */
  unknown: boolean;
}

/**
 * The unindented unit line of a `systemctl status` header: an optional state glyph
 * (`●`/`○`/`×`/`↻`, or the ASCII `*`/`x` a non-UTF-8 terminal gets), the unit name (it
 * contains a `.` and never a `/`, so a lone script path from rc noise is not taken), then either ` - <description>` or the end of the line (a masked unit).
 * Group 1 is the description.
 */
const UNIT_LINE = /^(?:[●○×↻*x][ \t]+)?[^\s/]*\.[^\s/]+(?:[ \t]+-[ \t]+(.*?))?[ \t]*$/m;
/** An indented systemd key that only the status header carries, for a header with no unit line. */
const HEADER_KEY_LINE = /^[ \t]+(?:Loaded|Active):/m;

/**
 * The unit's status header from `systemctl status` output. It is anchored on the first
 * indented `Loaded:`/`Active:` key, starting one line earlier when that line is the unit
 * line, rather than at offset 0: a login shell's rc noise ("stty: 'standard input':
 * Inappropriate ioctl for device") comes first (serviceStatus puts stderr ahead of stdout; rc
 * output on stdout precedes systemctl's anyway), often followed by a blank line, and
 * must not become the header. UNIT_LINE alone is not the anchor because it also matches any
 * dotted token on its own line (a hostname, `v1.2.3` from `node -v` in .bashrc); a bare
 * UNIT_LINE match is used only when no key line exists (a masked or minimal unit). It ends at
 * the next blank line, which separates it from the journal tail. With neither marker the text
 * from the first non-blank line is used. CRLF is normalised to LF.
 */
function serviceStatusHeader(raw: string): string {
  const text = raw.replace(/\r\n?/g, "\n");
  let start = text.search(HEADER_KEY_LINE);
  if (start !== -1) {
    // The line just before the key, when it is the unit line, opens the header.
    const prevEnd = start - 1;
    if (prevEnd >= 0) {
      const prevStart = text.lastIndexOf("\n", prevEnd - 1) + 1;
      if (UNIT_LINE.test(text.slice(prevStart, prevEnd))) start = prevStart;
    }
  } else {
    start = text.search(UNIT_LINE);
  }
  const body = start === -1 ? text.replace(/^(?:[ \t]*\n)+/, "") : text.slice(start);
  const blank = body.search(/\n[ \t]*(?:\n|$)/);
  return blank === -1 ? body : body.slice(0, blank);
}

export async function serviceStatus(client: Client, serviceName: string, timeoutMs = 30000): Promise<ServiceStatus> {
  // `--` so a service name starting with `-` isn't parsed as a systemctl flag.
  // `env LC_ALL=C` pins systemctl's output language so the English-anchored parsing below
  // holds on hosts whose default locale is not English (there, a RUNNING service parsed as
  // active:false with the status falling back to "active" and no error anywhere). It is the
  // `env` form, not a bare `LC_ALL=C cmd` assignment prefix, and stderr is NOT folded in
  // with `2>&1`: the command runs in the remote user's login shell, and csh/tcsh reject the
  // prefix ("LC_ALL=C: Command not found.") and read `2>&1` as an argument `2` plus `>&1`,
  // sending both streams to a file named `1` -- a running service then read as unknown.
  // exec() returns stderr separately, so it is joined here instead: first, where `2>&1`
  // put a login shell's rc noise, which the header search below already skips.
  const result = await exec(client, `env LC_ALL=C systemctl status -- ${shellQuoteAnyShell(serviceName)}`, timeoutMs);
  const raw =
    result.stderr && result.stdout
      ? `${result.stderr}${result.stderr.endsWith("\n") ? "" : "\n"}${result.stdout}`
      : result.stderr || result.stdout;
  // Every field is parsed from the status header only, and only as a line's own key. The
  // journal tail below the header is arbitrary log text: an inactive unit whose log quotes
  // "Main PID: 1234" or "Active: active (running)" must not report those as its own.
  const header = serviceStatusHeader(raw);

  // `since` is captured from the Active line itself, so a journal line ("idle since 12:00;
  // retrying") cannot stand in for a unit whose Active line has none. The `since` group may
  // follow further text on that line: a restarting unit prints a second parenthesised
  // state, "Active: activating (auto-restart) (Result: exit-code) since ...;".
  const activeMatch = header.match(
    /^[ \t]*Active:[ \t]+(\S+)[ \t]+\(([^)\n]+)\)(?:[^\n]*?[ \t]since[ \t]+([^;\n]+?);)?/m,
  );
  // systemctl puts the description on the UNINDENTED header line, e.g.
  // "* nginx.service - A high performance web server" (optionally led by a status
  // bullet). Match an optional bullet/leading non-word run, the unit token, " - ",
  // then the description. Indented lines (the keyed fields, CGroup process lines) are
  // excluded, so a process command line containing " - " is never read as the description.
  // UNIT_LINE is tried first: it knows the ASCII `x` glyph ("x foo.service - Foo"), which
  // the generic form reads as the unit token. The generic form covers a dotless unit token.
  const unitLine = header.match(UNIT_LINE);
  const descMatch = unitLine?.[1] !== undefined ? unitLine : header.match(/^(?![ \t])[^\w\n]*\S+[ \t]+-[ \t]+(.+)$/m);
  // Line-anchored: a CGroup line ("└─55 /bin/sh -c 'echo Main PID: 1234'") is in the header
  // too, and its command line is arbitrary text. A Main PID that records an exit
  // ("Main PID: 9 (code=exited, status=0/SUCCESS)", or code=killed/dumped) names a process
  // that is gone, so it is not reported as the unit's pid.
  const pidMatch = header.match(/^[ \t]*Main PID:[ \t]+(\d+)(?![^\n]*\(code=)/m);

  // No `Active:` line + non-zero exit means systemctl could not answer (unit missing,
  // systemd not running, permission denied). That's an error case agents need to
  // distinguish from "service exists but is stopped" -- the latter still has a parseable
  // `Active: inactive (dead)` line and a zero or one exit code depending on systemd version.
  const unknown = !activeMatch && result.code !== 0;
  // With no parseable Active line, the exit code is the only answer: `systemctl status`
  // exits 0 only for an active unit. `active` and `status` both come from it, so the
  // fallback can no longer report status "active" beside active:false.
  const fallbackStatus = result.code === 0 ? "active" : "inactive";

  return {
    name: serviceName,
    active: activeMatch ? activeMatch[1] === "active" : fallbackStatus === "active",
    status: activeMatch ? `${activeMatch[1]} (${activeMatch[2]})` : fallbackStatus,
    // An empty description ("● a.service - ") is no description.
    description: descMatch?.[1]?.trim() || undefined,
    since: activeMatch?.[3]?.trim(),
    pid: pidMatch ? Number.parseInt(pidMatch[1], 10) : undefined,
    raw,
    unknown,
  };
}
