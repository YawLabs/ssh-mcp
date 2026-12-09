import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir, hostname, userInfo } from "node:os";
import { join } from "node:path";
import { domainToASCII } from "node:url";
import {
  Client,
  type ClientChannel,
  type ConnectConfig,
  type ServerHostKeyAlgorithm,
  type SFTPWrapper,
  type Stats,
} from "ssh2";
import {
  agentStartSuggestion,
  bracketedIpv6Inner,
  checkKnownHosts,
  checkSshAgent,
  checkSshConfig,
  checkSshKeys,
  type DiagnosticResult,
  defaultKnownHostsFiles,
  firstUserKnownHostsFile,
  hostKeyAliasPinCommand,
  INVALID_SSH_HOST_SUGGESTION,
  interpretKnownHostsLookup,
  isInternationalHostname,
  isStrictHostKeyMode,
  isValidHostname,
  isValidSshHost,
  type KnownHostsFile,
  type KnownHostsFiles,
  keyscanCommand,
  knownHostsFileFlag,
  knownHostsFileList,
  knownHostsFileMayExist,
  knownHostsFilesFromSshG,
  knownHostsFilesFromSshGAsync,
  knownHostsLookupArgs,
  knownHostsSpellings,
  type RunArgsResult,
  runArgs,
  runArgsAsync,
  type SshGTarget,
  sshGArgs,
  WINDOWS_AGENT_PIPE,
} from "./diagnose.js";
import {
  connectViaProxyCommand,
  isProxyCommandError,
  PROXY_COMMAND_ERROR_CODE,
  ProxyCommandError,
  proxyTokenValueIsSafe,
} from "./proxy-command.js";
import { expandSshTokens, PROXY_COMMAND_TOKENS, parseSshConfigOutput } from "./ssh-config.js";

export { isProxyCommandError, PROXY_COMMAND_ERROR_CODE, ProxyCommandError };

export interface SSHConfig {
  host: string;
  port?: number;
  username?: string;
  privateKeyPath?: string;
  password?: string;
  agent?: string;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  code: number;
  /** True when stdout was truncated at the byte cap. */
  stdoutTruncated?: boolean;
  /** True when stderr was truncated at the byte cap. */
  stderrTruncated?: boolean;
  /**
   * Signal name if the remote channel closed via signal instead of exit, as ssh2 reports
   * it: SIG-prefixed ("SIGTERM", "SIGKILL"), not the bare name on the wire.
   */
  signal?: string;
}

interface SshConfigResult {
  hostname: string;
  user: string;
  port: string;
  identityFiles: string[];
  proxyJump?: string;
  /**
   * The `proxycommand` line, verbatim (tokens unexpanded), and only when no ProxyJump
   * applies. `ssh -G` prints just the first-obtained of the two (measured, OpenSSH
   * 10.6p2 and Win32 9.5p2), and `ProxyCommand none` prints no line at all.
   */
  proxyCommand?: string;
  /** `proxyusefdpass yes`: the command hands back a socket fd, which we cannot take. */
  proxyUseFdpass?: boolean;
  /** The `identityagent` line, verbatim; absent when ssh_config has no IdentityAgent. */
  identityAgent?: string;
  /** The `hostkeyalias` line, for the %k token and as THE known_hosts lookup name. */
  hostKeyAlias?: string;
  /** The `userknownhostsfile` / `globalknownhostsfile` files the known_hosts lookups read. */
  knownHostsFiles: KnownHostsFiles;
}

/** Why the hostVerifier turned a server's host key down. */
export type HostKeyRejectionReason =
  /** No known_hosts entry at all, and strict mode is on (SSH_MCP_STRICT_HOSTKEYS, see isStrictHostKeyMode). */
  | "unknown-host-strict"
  /** known_hosts has entries for this host, but none of the algorithm the server offered. */
  | "algorithm-not-in-known-hosts"
  /** known_hosts has an entry of the offered algorithm and the bytes differ. */
  | "key-mismatch"
  /**
   * ssh_config sets a HostKeyAlias that cannot be looked up (knownHostsAliasName,
   * diagnose.ts). Refused whatever the mode: OpenSSH would look the host up under it,
   * and treating it as unknown would accept any key for a host that may be pinned.
   */
  | "host-key-alias-unusable"
  /**
   * `ssh -G` ran and failed for this host (a bad option, a timeout), so its ssh_config --
   * UserKnownHostsFile, HostKeyAlias -- could not be read, and the default known_hosts
   * files have no entry. Refused whatever the mode: the host may well be pinned where
   * the unread config says, and treating it as unknown would accept any key.
   */
  | "ssh-config-unreadable";

export interface HostKeyRejection {
  reason: HostKeyRejectionReason;
  message: string;
}

export interface ResolvedConfig {
  connectConfig: ConnectConfig;
  proxyJump?: string;
  /**
   * The ssh_config ProxyCommand, tokens EXPANDED (expandProxyCommand), when the
   * connection is carried over that local command's stdio instead of a TCP dial.
   * Never set together with `proxyJump`. Part of the pool key, like `proxyJump`.
   */
  proxyCommand?: string;
  /**
   * Side channel written by `connectConfig.hostVerifier` when it rejects a key.
   * ssh2 reports every rejection with the same opaque "Host denied (verification
   * failed)" string (lib/protocol/kex.js), so the verifier records the reason here
   * and `enhanceSshError` folds it into the thrown error.
   */
  hostKeyRejection?: { current: HostKeyRejection | null };
  /**
   * Materializes `connectConfig.algorithms` (the host-key preference order); settles
   * once it is set. DELIBERATELY LAZY -- see the comment at its definition in
   * `resolveConfig`. `connectWithProxy` starts it at the top of a dial and awaits it
   * right before the dial itself; nothing else should, because nothing else can use the
   * answer. Idempotent (every call returns the same promise), and absent on a hand-built
   * ResolvedConfig, so callers use `?.()`.
   */
  applyHostKeyAlgorithms?: () => Promise<void>;
  /**
   * Which credentials `resolveConfig` chose, for the failure diagnostics only (the
   * dial reads `connectConfig`). `source` is the branch taken: an explicit
   * `privateKeyPath`, an explicit `password`, or the default agent-plus-key-file
   * offer. `keyFile` is the key file loaded, if any. Absent on a hand-built
   * ResolvedConfig, which the diagnostics treat as "unknown, assume default".
   */
  auth?: {
    source: "privateKeyPath" | "password" | "default";
    keyFile?: string;
    /**
     * The ssh_config IdentityAgent value (as `ssh -G` printed it) when that directive
     * chose the agent -- or chose none -- for the default offer. Absent when the
     * caller's `agent`, $SSH_AUTH_SOCK or the Windows pipe default decided it.
     */
    identityAgent?: string;
  };
  /**
   * Written by `connectWithProxy` when the connection to a ProxyJump hop failed, so
   * the target was never reached: the DEEPEST hop that failed, as named in the
   * ProxyJump value (`host`, and `label` in its full `user@host:port` spelling), and
   * that hop's own ResolvedConfig. The failure diagnostics describe this hop's dial
   * target and credentials instead of the target's -- a bastion that refuses the
   * dead SSH_AUTH_SOCK agent is not explained by the target's `password`. Cleared at
   * the start of every dial; absent when the failure was the target's own.
   */
  failedJumpHop?: { host: string; label: string; resolved: ResolvedConfig };
  /**
   * Where the hostVerifier looks this host up: the known_hosts files and the HostKeyAlias
   * (when set, the only name). The failure diagnostics' Known Hosts check reads it, so
   * the check and the verifier consult the same files under the same name. Absent on a
   * hand-built ResolvedConfig (the check then uses OpenSSH's default files).
   */
  knownHosts?: { files: KnownHostsFiles; hostKeyAlias?: string };
}

// `ssh -G <host>` is a subprocess spawn costing ~0.3-0.9s (worst on Windows; run
// asynchronously by warmSshConfig, see below). resolveConfig() runs on EVERY pool acquire, including hits on an
// already-warm pooled connection, so without this memo N concurrent acquires of
// one host pay N spawns for an answer that cannot differ between them. A
// SUCCESSFUL answer is cached for process lifetime: ssh_config is read at
// startup-ish cadence and a running server is expected to be restarted after
// config edits. A FAILED probe is cached only briefly (SSH_CONFIG_FAILURE_TTL_MS):
// caching it for the process lifetime would let one transient failure (runArgs'
// 10s timeout, a slow `Match exec`) drop that host's HostName / User / Port /
// IdentityFile / ProxyJump until restart, while not caching it at all made a
// DETERMINISTIC failure (e.g. a macOS-only `UseKeychain` line -> "Bad configuration
// option", exit 255) pay a spawn on every single acquire.
//
// Keyed on host + the caller's user + port, not the host alone: the lookup passes those
// as -l / -p (sshGArgs), and the answer depends on them -- `Match user deploy` hands
// deploy its own IdentityFile / ProxyJump, and IdentityAgent's %r / %p expand with them.
// A host-only key gave every user the answer computed for whoever asked first.
//
// Both maps are BOUNDED (SSH_CONFIG_MEMO_MAX, oldest-used out first) and an expired
// failure is deleted when it is next read: host, user and port are caller input, so an
// agent sweeping ports or hosts would otherwise grow them for the life of the process.
const SSH_CONFIG_FAILURE_TTL_MS = 30_000;
const SSH_CONFIG_MEMO_MAX = 512;
const sshConfigCache = new Map<string, SshConfigResult>();
/**
 * `unreadable`: set when `ssh -G` RAN and failed (see sshGUnreadable), as opposed to ssh
 * not being installed. resolveConfig then fails the host-key check closed for that host.
 */
const sshConfigFailures = new Map<string, { at: number; unreadable?: string }>();

/** Insert or refresh `key` as the most recently used entry, evicting the oldest past `max`. */
function setBounded<K, V>(map: Map<K, V>, key: K, value: V, max: number): void {
  map.delete(key);
  map.set(key, value);
  while (map.size > max) {
    const oldest = map.keys().next();
    if (oldest.done) break;
    map.delete(oldest.value);
  }
}

/**
 * Why `ssh -G` could not be used although ssh RAN: it exited non-zero (a bad option, an
 * unreadable Include), our timeout killed it (a slow `Match exec`), a signal killed it or
 * it overflowed runArgs' 1 MB buffer. Undefined otherwise -- above all for a spawn failure
 * (ENOENT, ssh is not installed), where there is no ssh_config to honour and the default
 * known_hosts files under the caller's name are the right lookup, as before.
 *
 * A signal or buffer kill carries no exit code and no timeout note (runArgs, diagnose.ts),
 * so they are recognised by the text Node leaves: "Command failed: ..." is the message of
 * a child that RAN (a spawn error reads "spawnSync ssh ENOENT"), ENOBUFS / "maxBuffer
 * length exceeded" name the overflow, and an output of a megabyte or more can only be one.
 * Narrow on purpose: an exit-code-less failure with other text keeps the fallback.
 */
function sshGUnreadable(result: RunArgsResult): string | undefined {
  const out = result.stdout;
  const ranAndDied =
    /\btimed out after\b/.test(out) ||
    /^Command failed:/.test(out.trimStart()) ||
    /\bENOBUFS\b|maxBuffer length exceeded/.test(out) ||
    out.length >= 1024 * 1024;
  if (typeof result.exitCode !== "number" && !ranAndDied) return undefined;
  const first = result.stdout
    .split("\n")
    .map((l) => l.trim())
    .find(Boolean);
  const reason = first ?? `exit status ${result.exitCode}`;
  return reason.length > 200 ? `${reason.slice(0, 200)}...` : reason;
}

/** Test-only: drop memoized `ssh -G` results so a suite can vary ssh_config. */
export function clearSshConfigCache(): void {
  sshConfigCache.clear();
  sshConfigFailures.clear();
}

// The argv is the key: it is exactly what the answer depends on, and sshGArgs drops a
// login or port it would not pass, so such a call shares the plain lookup's entry.
function sshConfigKey(host: string, target: SshGTarget): string {
  return sshGArgs(host, target).join("\0");
}

/** The memoized answer for `key`: a result, null for a failure still inside its TTL, or undefined (ask). */
function sshConfigMemo(key: string): SshConfigResult | null | undefined {
  const cached = sshConfigCache.get(key);
  if (cached) {
    setBounded(sshConfigCache, key, cached, SSH_CONFIG_MEMO_MAX); // most recently used
    return cached;
  }
  const failed = sshConfigFailures.get(key);
  if (failed !== undefined) {
    if (Date.now() - failed.at < SSH_CONFIG_FAILURE_TTL_MS) return null;
    sshConfigFailures.delete(key);
  }
  return undefined;
}

function rememberSshConfig(key: string, outcome: SshConfigOutcome): void {
  if (outcome.result) {
    setBounded(sshConfigCache, key, outcome.result, SSH_CONFIG_MEMO_MAX);
    sshConfigFailures.delete(key);
  } else {
    setBounded(
      sshConfigFailures,
      key,
      { at: Date.now(), ...(outcome.unreadable !== undefined ? { unreadable: outcome.unreadable } : {}) },
      SSH_CONFIG_MEMO_MAX,
    );
  }
}

/** One `ssh -G` lookup: the parsed answer, or null and -- when ssh ran and failed -- why. */
interface SshConfigOutcome {
  result: SshConfigResult | null;
  unreadable?: string;
}

// SYNC, and deliberately left so: resolveConfig() is synchronous and called from a dozen
// places (the pool's admission path relies on resolving and admitting in one turn, and the
// library exports it), so making it await would ripple through all of them. The spawn is
// kept off the event loop instead by warmSshConfig(), which every dialing entry point --
// connect() and the pool's acquires -- awaits first: by the time resolveConfig() runs, the
// answer is in the memo and nothing is spawned here. This sync spawn remains only for a
// direct library call to resolveConfig(), or a failure memo that expired in between.
function resolveFromSshConfig(host: string, target: SshGTarget = {}): SshConfigResult | null {
  const key = sshConfigKey(host, target);
  const memo = sshConfigMemo(key);
  if (memo !== undefined) return memo;
  const outcome = resolveFromSshConfigUncached(host, target);
  rememberSshConfig(key, outcome);
  return outcome.result;
}

/** Why the memoized `ssh -G` for this lookup ran and failed, if it did (see sshGUnreadable). */
function sshConfigUnreadable(host: string, target: SshGTarget): string | undefined {
  return sshConfigFailures.get(sshConfigKey(host, target))?.unreadable;
}

// Validate before spawning, and put `--` before the host as well: a host such as
// `-E/path` or `-oProxyCommand=x` must never reach ssh as an option. IPv6 is
// checked in its bracketed form, the only shape isValidHostname recognizes.
function sshGHostIsArgvSafe(host: string): boolean {
  const bare = unbracketHost(host);
  return isValidHostname(bare.includes(":") ? `[${bare}]` : bare);
}

function resolveFromSshConfigUncached(host: string, target: SshGTarget): SshConfigOutcome {
  if (!sshGHostIsArgvSafe(host)) return { result: null };
  // runArgs never throws (it folds every spawn failure into ok:false) and the
  // parser is pure string work, so there is nothing here to catch.
  const run = runArgs("ssh", sshGArgs(host, target));
  if (!run.ok) return { result: null, unreadable: sshGUnreadable(run) };
  const { all, identityFiles } = parseSshConfigOutput(run.stdout);
  return { result: sshConfigResult(host, all, identityFiles, knownHostsFilesFromSshG(all)) };
}

// resolveFromSshConfigUncached without blocking: the same validation, argv and answer.
async function resolveFromSshConfigAsync(host: string, target: SshGTarget): Promise<SshConfigOutcome> {
  if (!sshGHostIsArgvSafe(host)) return { result: null };
  const run = await runArgsAsync("ssh", sshGArgs(host, target));
  if (!run.ok) return { result: null, unreadable: sshGUnreadable(run) };
  const { all, identityFiles } = parseSshConfigOutput(run.stdout);
  return { result: sshConfigResult(host, all, identityFiles, await knownHostsFilesFromSshGAsync(all)) };
}

// One `ssh -G` lookup in flight per argv, so a burst of acquires of one host shares a spawn.
const sshConfigInFlight = new Map<string, Promise<SshConfigResult | null>>();

function warmSshConfigEntry(host: string, target: SshGTarget): Promise<SshConfigResult | null> {
  const key = sshConfigKey(host, target);
  const memo = sshConfigMemo(key);
  if (memo !== undefined) return Promise.resolve(memo);
  let inFlight = sshConfigInFlight.get(key);
  if (!inFlight) {
    inFlight = resolveFromSshConfigAsync(host, target).then((outcome) => {
      rememberSshConfig(key, outcome);
      sshConfigInFlight.delete(key);
      return outcome.result;
    });
    sshConfigInFlight.set(key, inFlight);
  }
  return inFlight;
}

/**
 * Runs, without blocking the event loop, every `ssh -G` lookup that `resolveConfig(config)`
 * and the dial after it will make -- the target's, and each ProxyJump hop's that
 * connectWithProxy resolves -- into the memo those synchronous calls read, so they find
 * the answer there instead of spawning. Best effort and never throws: whatever it does not
 * cover (an input resolveConfig will refuse, an exotic jump spec) is resolved exactly as
 * before, synchronously. The answers are the ones the sync path would have computed.
 */
export async function warmSshConfig(config: SSHConfig): Promise<void> {
  try {
    // resolveConfig refuses these before any lookup; nothing to warm.
    if (!isValidSshHost(config.host) || config.username?.startsWith("-")) return;
    const target = await warmSshConfigEntry(config.host, {
      user: config.username || undefined,
      port: config.port,
    });
    await warmJumpChain(target?.proxyJump, 1);
  } catch {
    // Best effort: resolveConfig() runs any lookup this missed itself.
  }
}

/**
 * True when warmSshConfig(config) has nothing left to do: every lookup it would run is
 * already answered by the memo. Lets a caller skip the await -- and so keep resolving and
 * admitting in one synchronous turn -- in the steady state where the host was seen before.
 */
export function sshConfigIsWarm(config: SSHConfig): boolean {
  try {
    if (!isValidSshHost(config.host) || config.username?.startsWith("-")) return true;
    const target = sshConfigMemo(sshConfigKey(config.host, { user: config.username || undefined, port: config.port }));
    if (target === undefined) return false;
    let proxyJump = target?.proxyJump;
    for (let depth = 1; proxyJump && depth <= MAX_PROXY_JUMP_DEPTH; depth++) {
      const hops = parseJumpSpec(proxyJump);
      if (!jumpHopsResolvable(hops)) return true; // refused before any hop is resolved
      const answers = hops.map((hop) =>
        sshConfigMemo(sshConfigKey(hop.host, { user: hop.username || undefined, port: hop.port })),
      );
      if (answers.some((a) => a === undefined)) return false;
      proxyJump = answers[0]?.proxyJump;
    }
    return true;
  } catch {
    // An unparseable jump spec: warmSshConfig would give up on it the same way.
    return true;
  }
}

function jumpHopsResolvable(hops: JumpHop[]): boolean {
  return hops.every((hop) => isValidSshHost(hop.host) && !hop.username?.startsWith("-"));
}

// The hops connectWithProxy resolves for a ProxyJump value: every hop in it, each with the
// username / port the spec gives (as connectWithProxy passes them to resolveConfig), and
// then the FIRST hop's own ssh_config ProxyJump -- the later hops' are never read, because
// connectWithProxy replaces them with the explicit chain to their left. Bounded by the same
// depth connectWithProxy enforces, which also ends a configured cycle.
async function warmJumpChain(proxyJump: string | undefined, depth: number): Promise<void> {
  if (!proxyJump || depth > MAX_PROXY_JUMP_DEPTH) return;
  const hops = parseJumpSpec(proxyJump);
  // connectWithProxy refuses the WHOLE chain, before resolving any hop, when one is bad.
  if (!jumpHopsResolvable(hops)) return;
  const answers = await Promise.all(
    hops.map((hop) => warmSshConfigEntry(hop.host, { user: hop.username || undefined, port: hop.port })),
  );
  await warmJumpChain(answers[0]?.proxyJump, depth + 1);
}

function sshConfigResult(
  host: string,
  all: Record<string, string>,
  identityFiles: string[],
  knownHostsFiles: KnownHostsFiles,
): SshConfigResult {
  const proxyJump = all.proxyjump && all.proxyjump !== "none" ? all.proxyjump : undefined;

  return {
    hostname: all.hostname || host,
    user: all.user || "",
    port: all.port || "22",
    identityFiles,
    proxyJump,
    // ProxyJump wins if both were ever printed: it is the route this module already
    // knows, and OpenSSH never uses both for one connection.
    proxyCommand: !proxyJump && all.proxycommand && all.proxycommand !== "none" ? all.proxycommand : undefined,
    proxyUseFdpass: all.proxyusefdpass?.toLowerCase() === "yes",
    // `ssh -G` prints no identityagent line at all when the directive is absent
    // (measured, OpenSSH 10.6p2 and Windows 9.5p2), so undefined means "unset".
    identityAgent: all.identityagent || undefined,
    hostKeyAlias: all.hostkeyalias || undefined,
    knownHostsFiles,
  };
}

/**
 * The agent socket the default offer uses, and the raw IdentityAgent value when that
 * directive decided it. Precedence: an explicit caller `agent` > ssh_config
 * IdentityAgent > $SSH_AUTH_SOCK > the Windows OpenSSH pipe.
 *
 * The IdentityAgent value is used as `ssh -G` printed it, NOT re-run through
 * expandSshTokens: ssh -G has already expanded ~, % tokens and ${VAR} in it (measured
 * on OpenSSH 10.6p2 and OpenSSH_for_Windows 9.5p2), so a second pass would turn the
 * `%` a `%%` left behind into a bogus token. Only a leading `~` is expanded again,
 * which is a no-op on an expanded path and covers an ssh that prints it raw.
 */
function resolveAgentSocket(
  explicit: string | undefined,
  identityAgent: string | undefined,
  home: string,
): { sock: string | undefined; identityAgent?: string } {
  // Unset, or the SSH_AUTH_SOCK keyword (OpenSSH: "read the location from
  // SSH_AUTH_SOCK"): the environment, else the Windows pipe -- which is also what
  // Win32-OpenSSH falls back to when the variable is unset.
  const fromEnv = () => process.env.SSH_AUTH_SOCK || (process.platform === "win32" ? WINDOWS_AGENT_PIPE : undefined);
  if (explicit) return { sock: explicit };
  // The keyword is NOT recorded as an IdentityAgent decision: it chose exactly what the
  // unset case chooses, so diagnostics must treat it as unset (offeredAgentIsProbed keeps
  // the "SSH_AUTH_SOCK is not set" check, which is the relevant one when it is unset).
  if (identityAgent === undefined || identityAgent === "SSH_AUTH_SOCK") return { sock: fromEnv() };
  // `none` disables the agent outright; the Windows pipe default does not apply.
  if (identityAgent === "none") return { sock: undefined, identityAgent };
  // `$NAME` (no braces) names the variable holding the socket; ssh -G leaves this form
  // verbatim. Unset means no agent, as in OpenSSH -- not a fall back to SSH_AUTH_SOCK.
  if (identityAgent.startsWith("$") && !identityAgent.startsWith("${")) {
    return { sock: process.env[identityAgent.slice(1)] || undefined, identityAgent };
  }
  let sock = expandTilde(identityAgent, home);
  // An MSYS / Git-for-Windows ssh first on PATH prints its own drive spelling
  // (`/c/Users/...`), which Node on Windows cannot open. `//./pipe/...` is untouched:
  // its second character is a slash, and ssh2 recognizes that pipe form itself.
  // Only drive paths are rewritten: an MSYS-only path such as `/tmp/ssh-XXXX/agent.N`
  // has no Windows spelling Node can derive, so it passes through and ssh2 will fail to
  // open it -- the same as such a path in SSH_AUTH_SOCK.
  if (process.platform === "win32") {
    const msys = /^\/([a-zA-Z])\//.exec(sock);
    if (msys) sock = `${msys[1].toUpperCase()}:/${sock.slice(3)}`;
  }
  return { sock, identityAgent };
}

/** The local uid for %i. Node has no getuid on Windows; Win32-OpenSSH 9.5p2 printed 1. */
function localUid(): string {
  return typeof process.getuid === "function" ? String(process.getuid()) : "1";
}

/** The local user name for %u, without throwing in an env-stripped container. */
function localUserName(): string {
  try {
    return userInfo().username;
  } catch {
    return process.env.USER || process.env.USERNAME || "";
  }
}

/**
 * Expand a leading `~` the way a shell does for the CURRENT user only: `~` alone,
 * `~/...`, and on Windows `~\...`. Every other spelling is returned untouched --
 * `~alice/.ssh/id` names another user's home (which we cannot resolve portably) and
 * `~backup.key` is a relative file whose name starts with a tilde; joining either
 * onto our own home produced an ENOENT for a path the caller never named.
 */
export function expandTilde(path: string, home: string = homedir()): string {
  if (path === "~") return home;
  if (path.startsWith("~/") || (process.platform === "win32" && path.startsWith("~\\"))) {
    return join(home, path.slice(2));
  }
  return path;
}

/**
 * Strip the brackets off an IPv6 literal. Both spellings reach us: a caller may
 * pass `[::1]` (the form `isValidHostname` accepts), while `ssh -G '[::1]'`
 * answers `hostname ::1`, so `resolveConfig` also carries the bare form.
 */
export function unbracketHost(host: string): string {
  return host.length > 2 && host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

/**
 * The known_hosts spellings `ssh-keygen -F` will actually match, in lookup order.
 *
 * Verified against OpenSSH's ssh-keygen: for a default-port entry the address is
 * stored (and looked up) BARE -- `-F '::1'` hits a `::1` line while `-F '[::1]'`
 * misses it -- and for a non-default port it is `[::1]:2222`, never the
 * double-bracketed `[[::1]]:2222` the old `[${host}]:${port}` template produced
 * when handed an already-bracketed host. An internationalized host is looked up by
 * its punycode (`bücher.de` -> `xn--bcher-kva.de`), so no Unicode reaches the argv.
 *
 * Returns [] when the host fails injection validation. IPv6 is validated in its
 * bracketed form because that is the only shape `isValidHostname` recognizes
 * (its plain-host regex has no ':'), which is why a bare `::1` -- the exact
 * string `ssh -G` hands back -- used to fail validation and silently yield no
 * known_hosts keys at all. One implementation (knownHostsSpellings, diagnose.ts)
 * serves this and checkKnownHosts.
 */
export function knownHostsTargets(host: string, port?: number): string[] {
  return knownHostsSpellings(host, port);
}

export interface KnownHostEntry {
  /** Host key type as recorded in known_hosts, e.g. "ssh-ed25519" or "ssh-rsa". */
  type: string;
  /** Raw public key blob (base64-decoded). */
  key: Buffer;
  /** The known_hosts file the entry was read from. */
  file?: KnownHostsFile;
}

/** Where a lookup reads: the files (default: OpenSSH's defaults) and the HostKeyAlias. */
export interface KnownHostsLookupOptions {
  files?: KnownHostsFiles;
  /** When set, the ONE name looked up, bare whatever the port (knownHostsSpellings). */
  hostKeyAlias?: string;
}

// Looks up entries via `ssh-keygen -F` so hashed known_hosts lines (|1|...) resolve
// transparently without us reimplementing HMAC -- once per file OpenSSH reads (every
// UserKnownHostsFile, then every GlobalKnownHostsFile), not just ~/.ssh/known_hosts.
//
// Returns the entries for EVERY spelling knownHostsTargets yields (for a non-22
// port: `[host]:port` and the bare host). Neither the accept/reject decision nor
// the algorithm ordering may use that union -- see buildHostVerifier and
// cachedKnownHostTypes, which both prefer the port-qualified entries.
export function readKnownHostsEntries(
  host: string,
  port?: number,
  options: KnownHostsLookupOptions = {},
): KnownHostEntry[] {
  const files = options.files ?? defaultKnownHostsFiles();
  return knownHostsSpellings(host, port, options.hostKeyAlias).flatMap((t) => readKnownHostsTarget(t, files));
}

/**
 * Entries for ONE known_hosts target spelling: one `ssh-keygen -F <target> -f <file>`
 * per file that may exist. The target must come from knownHostsSpellings, which is
 * what validates it. A file ssh-keygen cannot read is noted in `problems` and skipped:
 * it pins nothing, and it must never crash a verifier.
 */
//
// SYNC, and reached only from readKnownHostsEntries / readKnownHostsKeys: exported library
// API with a synchronous signature, called by no tool. The connection path reads through
// readKnownHostsTargetAsync below.
function readKnownHostsTarget(target: string, files: KnownHostsFiles, problems?: string[]): KnownHostEntry[] {
  const entries: KnownHostEntry[] = [];
  for (const file of knownHostsFileList(files)) {
    if (!knownHostsFileMayExist(file)) continue;
    collectKnownHostsLookup(file, runArgs("ssh-keygen", knownHostsLookupArgs(target, file)), entries, problems);
  }
  return entries;
}

function collectKnownHostsLookup(
  file: KnownHostsFile,
  result: { stdout: string; ok: boolean },
  entries: KnownHostEntry[],
  problems?: string[],
): void {
  const { output, problem } = interpretKnownHostsLookup(file, result);
  if (problem && problems && !problems.includes(problem)) problems.push(problem);
  for (const entry of parseKeygenFindOutput(output)) entries.push({ ...entry, file });
}

/**
 * The `ssh-keygen -F` answers of one lookup round, by target and file. Scoped to ONE
 * handshake (one hostVerifier call) or one algorithm-order computation and then dropped,
 * so a spelling that comes up twice in that round (two verifier hosts with the same lookup
 * name) costs one spawn, while every new handshake still reads known_hosts fresh.
 */
type KnownHostsLookupCache = Map<string, Promise<{ stdout: string; ok: boolean }>>;

/**
 * readKnownHostsTarget without blocking the event loop: one `ssh-keygen -F` per file, all
 * started at once (each bounded by runArgsAsync's timeout), then folded IN FILE ORDER --
 * the same entries and the same `problems`, in the same order, as the sequential read.
 * runArgsAsync never rejects, so a lookup that fails is the same ok:false it always was.
 */
async function readKnownHostsTargetAsync(
  target: string,
  files: KnownHostsFiles,
  cache: KnownHostsLookupCache,
  problems?: string[],
): Promise<KnownHostEntry[]> {
  const lookups = knownHostsFileList(files)
    .filter(knownHostsFileMayExist)
    .map((file) => {
      const key = `${target}\0${file.implicit ? "\0implicit" : file.path}`;
      let result = cache.get(key);
      if (!result) {
        result = runArgsAsync("ssh-keygen", knownHostsLookupArgs(target, file));
        cache.set(key, result);
      }
      return { file, result };
    });
  const entries: KnownHostEntry[] = [];
  for (const { file, result } of lookups) collectKnownHostsLookup(file, await result, entries, problems);
  return entries;
}

/** readKnownHostsTargetAsync for several targets at once, concatenated in target order. */
async function readKnownHostsTargetsAsync(
  targets: readonly string[],
  files: KnownHostsFiles,
  cache: KnownHostsLookupCache,
  problems?: string[],
): Promise<Array<{ target: string; entries: KnownHostEntry[] }>> {
  // Each target gets its own problems list, merged in target order afterwards, so the
  // parallel reads report "Could not read" exactly as the sequential ones did.
  const reads = await Promise.all(
    targets.map(async (target) => {
      const own: string[] = [];
      return { target, entries: await readKnownHostsTargetAsync(target, files, cache, own), problems: own };
    }),
  );
  if (problems) {
    for (const read of reads) for (const p of read.problems) if (!problems.includes(p)) problems.push(p);
  }
  return reads.map(({ target, entries }) => ({ target, entries }));
}

function parseKeygenFindOutput(stdout: string): KnownHostEntry[] {
  const entries: KnownHostEntry[] = [];
  if (!stdout.trim()) return entries;
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    // Format: <host-or-hash> <keytype> <base64> [comment]
    const parts = trimmed.split(/\s+/);
    // ...UNLESS the line carries a marker. `ssh-keygen -F` echoes matching lines
    // VERBATIM, and a marker line has an extra LEADING field, so every index
    // shifts by one: for "@cert-authority *.corp.example.com ssh-ed25519 AAAA..."
    // parts[1] is the host PATTERN (stored as if it were the key type) and parts[2]
    // is the literal string "ssh-ed25519". The visible symptom was a rejection
    // message naming a host pattern where a key type belongs.
    //
    // Skipping them is a security fix as much as a parse one: a @cert-authority
    // line holds a CA's key, not this host's, and a @revoked line records a key
    // that must NEVER be accepted as valid.
    if (parts[0].startsWith("@")) continue;
    if (parts.length < 3) continue;
    // Node's base64 decoder never throws -- it drops characters it does not know --
    // so a corrupt line still "decodes", to junk. A junk entry would make the host
    // count as KNOWN and then reject every key it is offered. The blob carries its
    // own algorithm name, so keep the entry only when that agrees with the type
    // column; anything else is not a usable host key.
    const key = Buffer.from(parts[2], "base64");
    if (hostKeyBlobType(key) !== parts[1]) continue;
    entries.push({ type: parts[1], key });
  }
  return entries;
}

export function readKnownHostsKeys(host: string, port?: number, options?: KnownHostsLookupOptions): Buffer[] {
  return readKnownHostsEntries(host, port, options).map((e) => e.key);
}

/**
 * Parse the algorithm name out of an SSH public-key blob. The wire format always
 * begins with an SSH string: a uint32 big-endian length followed by that many
 * bytes, e.g. "ssh-ed25519". Returns null if the blob is not shaped like one.
 */
export function hostKeyBlobType(key: Buffer): string | null {
  if (key.length < 4) return null;
  const len = key.readUInt32BE(0);
  if (len === 0 || len > 64 || key.length < 4 + len) return null;
  const type = key.toString("utf8", 4, 4 + len);
  return /^[a-zA-Z0-9@._-]+$/.test(type) ? type : null;
}

// A known_hosts entry records the host key TYPE; the KEX negotiates a host-key
// ALGORITHM. The two strings are identical except for RSA, where RFC 8332 defines
// rsa-sha2-256 / rsa-sha2-512 as different SIGNATURE algorithms over the same
// ssh-rsa key -- so one ssh-rsa known_hosts line makes all three preferable.
const HOST_KEY_TYPE_TO_ALGORITHMS: Readonly<Record<string, readonly string[]>> = {
  "ssh-rsa": ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
};

// The one specifier both routes below load. Kept as a shared constant ONLY so the
// two spellings can never drift apart -- route 1 must keep the string LITERAL at
// its call site (that is the whole point), so this is deliberately not used there.
const SSH2_CONSTANTS_MODULE = "ssh2/lib/protocol/constants.js";

/**
 * Load ssh2's internal constants module, which is the only place it publishes its
 * negotiable host-key algorithm list (`require("ssh2")` re-exports Client / Server
 * / utils and nothing else). Its package.json has `main` and no `exports` map, so
 * the deep path resolves today; if that ever stops being true, every route here
 * fails and the caller skips the reorder entirely (no behavior change) rather than
 * hardcoding a list that could drift out of sync with the installed ssh2 and make
 * connect() throw "Unsupported algorithm".
 *
 * TWO routes, because the two builds this ships in have opposite needs and neither
 * route covers both:
 *
 *  1. A LITERAL `require(...)`. esbuild resolves that specifier at BUILD time, so
 *     a single-file binary build (bundle:true, format:cjs) INLINES the constants
 *     module into the binary -- which has no node_modules to resolve against at
 *     runtime. Route 2 alone was therefore dead in every Homebrew/Scoop binary:
 *     `createRequire(import.meta.url)` is opaque to any bundler, so it threw
 *     there, returned null, and the whole reorder silently no-opped. In the tsup
 *     ESM build ssh2 stays EXTERNAL and esbuild rewrites this call into its
 *     `__require` shim, which throws "Dynamic require ... is not supported" under
 *     a real ESM loader -- hence the try, and hence route 2.
 *  2. `createRequire(import.meta.url)`. The route that works in the published ESM
 *     dist (and under vitest / tsx), and the one a single-file binary cannot use.
 *
 * Verified by bundling this exact shape with both configurations: the CJS bundle
 * inlines the module and route 1 answers with no node_modules reachable at all,
 * while the ESM bundle keeps ssh2 external and falls through to route 2.
 */
function loadSsh2Constants(): { DEFAULT_SERVER_HOST_KEY?: unknown } | null {
  try {
    // Route 1 -- do NOT hoist this specifier into a variable: a bundler can only
    // follow a string literal, and hiding it behind SSH2_CONSTANTS_MODULE would
    // reintroduce exactly the invisibility this exists to fix.
    return require("ssh2/lib/protocol/constants.js");
  } catch {
    // Not a bundled/CJS context (`require` is undefined under a real ESM loader,
    // and esbuild's ESM shim throws for the same reason) -- try route 2.
  }
  try {
    return createRequire(import.meta.url)(SSH2_CONSTANTS_MODULE);
  } catch {
    return null;
  }
}

let ssh2DefaultHostKeyAlgos: string[] | null | undefined;
function defaultServerHostKeyAlgorithms(): string[] | null {
  if (ssh2DefaultHostKeyAlgos !== undefined) return ssh2DefaultHostKeyAlgos;
  const DEFAULT_SERVER_HOST_KEY = loadSsh2Constants()?.DEFAULT_SERVER_HOST_KEY;
  ssh2DefaultHostKeyAlgos =
    Array.isArray(DEFAULT_SERVER_HOST_KEY) &&
    DEFAULT_SERVER_HOST_KEY.length > 0 &&
    DEFAULT_SERVER_HOST_KEY.every((a) => typeof a === "string")
      ? (DEFAULT_SERVER_HOST_KEY as string[]).slice()
      : null;
  return ssh2DefaultHostKeyAlgos;
}

/**
 * Order the host-key algorithms so the ones we hold a known_hosts entry for are
 * negotiated first -- what OpenSSH does, and the reason it does not reject a host
 * whose known_hosts line is ecdsa while the server would rather offer ed25519.
 *
 * This is a PREFERENCE, never a restriction: the result is a permutation of
 * ssh2's own default list, so exactly the same algorithm set stays negotiable and
 * no reachable host becomes unconnectable. Deliberately built from ssh2's DEFAULT
 * list rather than its SUPPORTED list -- the latter additionally contains ssh-dss,
 * which ssh2 disables by default and we are not in the business of re-enabling.
 *
 * Returns null when there is nothing to do (no known_hosts types, ssh2's list
 * unreadable, or the preferred set already covers all-or-none of the defaults),
 * in which case the caller leaves `algorithms` unset.
 */
export function hostKeyAlgorithmOrder(knownHostTypes: ReadonlyArray<string>): string[] | null {
  if (knownHostTypes.length === 0) return null;
  const defaults = defaultServerHostKeyAlgorithms();
  if (!defaults) return null;

  const preferred = new Set<string>();
  for (const type of knownHostTypes) {
    for (const algo of HOST_KEY_TYPE_TO_ALGORITHMS[type] ?? [type]) preferred.add(algo);
  }

  const front = defaults.filter((a) => preferred.has(a));
  const back = defaults.filter((a) => !preferred.has(a));
  if (front.length === 0 || back.length === 0) return null;
  return [...front, ...back];
}

// `ssh-keygen -F` is a subprocess spawn (~0.2s each), so memoize the key TYPES
// briefly for the dial path -- one bastion fronting N targets, a pool retry after a
// dead connection, or two credentials against one host all dial the same host in
// quick succession. This memo is NOT what keeps the cost off a warm pool acquire:
// that is `applyHostKeyAlgorithms` being lazy (see resolveConfig), so nothing here
// runs at all unless we are actually connecting.
//
// This memo feeds the algorithm-PREFERENCE ordering only -- never the accept /
// reject decision, which buildHostVerifier always recomputes from a fresh read.
// A stale entry here can therefore only produce a slightly suboptimal negotiation
// order, never a wrong security outcome. Kept short so a mid-session
// `ssh-keyscan >> known_hosts` is picked up almost immediately.
const KNOWN_HOST_TYPE_TTL_MS = 5000;
const knownHostTypeCache = new Map<string, { at: number; types: string[] }>();

/** Test-only: drop the memoized known_hosts key types. */
export function clearKnownHostTypeCache(): void {
  knownHostTypeCache.clear();
}

// The types come from the SAME entry set buildHostVerifier decides with. For a
// non-22 port that means: the `[host]:port` entries ALONE when any exist (they are
// authoritative, and only they can accept), else the bare-host fallback entries.
// Ordering from the union instead -- `[h]:2222 ssh-rsa` plus a bare `h ssh-ed25519`
// line for the port-22 sshd -- negotiated ed25519 first, and the verifier then
// rejected that key as algorithm-not-in-known-hosts because the bare entry cannot
// accept once a port-qualified one exists. OpenSSH orders from the port-qualified
// entries the same way.
async function cachedKnownHostTypes(
  hosts: ReadonlyArray<string>,
  port: number | undefined,
  sources: { files: KnownHostsFiles; hostKeyAlias?: string },
): Promise<string[]> {
  // The files and alias are part of the answer, so part of the key: two aliases of one
  // HostName may name different UserKnownHostsFile / HostKeyAlias.
  const fileKey = knownHostsFileList(sources.files)
    .map((f) => f.path)
    .join("\0");
  const cacheKey = `${hosts.join(" ")}:${port ?? ""}:${sources.hostKeyAlias ?? ""}:${fileKey}`;
  const now = Date.now();
  const hit = knownHostTypeCache.get(cacheKey);
  if (hit && now - hit.at < KNOWN_HOST_TYPE_TTL_MS) {
    // Refresh recency (not the TTL clock): the memo is bounded least-recently-used.
    setBounded(knownHostTypeCache, cacheKey, hit, SSH_CONFIG_MEMO_MAX);
    return hit.types;
  }
  if (hit) knownHostTypeCache.delete(cacheKey);
  const targets = verifierTargets(hosts, port, sources.hostKeyAlias);
  const lookups: KnownHostsLookupCache = new Map();
  let entries: KnownHostEntry[] = decidingEntries(
    await readKnownHostsTargetsAsync(
      targets.map((t) => t[0]),
      sources.files,
      lookups,
    ),
  );
  if (entries.length === 0) {
    entries = (
      await readKnownHostsTargetsAsync(
        targets.flatMap((t) => t.slice(1)),
        sources.files,
        lookups,
      )
    ).flatMap((r) => r.entries);
  }
  const types = [...new Set(entries.map((e) => e.type))];
  setBounded(knownHostTypeCache, cacheKey, { at: now, types }, SSH_CONFIG_MEMO_MAX);
  return types;
}

// Build a hostVerifier that compares the server's key against known_hosts: every
// UserKnownHostsFile and GlobalKnownHostsFile `ssh -G` names (by default
// ~/.ssh/known_hosts{,2} and the system ssh_known_hosts{,2}), as OpenSSH reads them.
// - Known host, key matches: accept.
// - Known host, key mismatch: reject (MITM protection).
// - Unknown host: ACCEPT unless strict mode is on (isStrictHostKeyMode), then reject.
//
// That last branch is trust-ALWAYS, not trust-on-first-use, and the distinction is
// worth stating plainly: real TOFU pins the key it saw the first time and rejects a
// change afterwards. We never write to known_hosts, so nothing is ever pinned by
// connecting -- every connection to a host absent from known_hosts is a "first" use
// and is accepted, including one where an attacker swapped the key since the last
// call. Only hosts a user (or ssh-keyscan) put into known_hosts out of band get MITM
// protection. Set SSH_MCP_STRICT_HOSTKEYS=1 to require an entry.
//
// Looks the host up under the resolved HostName and, as a FALLBACK only, under the
// user-supplied host (e.g. a ssh_config alias) -- unless ssh_config sets HostKeyAlias,
// which OpenSSH looks up INSTEAD of every name. OpenSSH itself looks up the HostName
// alone (CheckHostIP adds the host's IP address, never the alias); the alias is still
// consulted because ssh_known_hosts_fix once recorded entries under it, but only when
// the HostName has no entry of its own (decidingEntries), so a leftover alias line
// cannot accept a key the HostName's entry contradicts. For a non-22 port only the
// `[host]:port` entries can reject; a bare-host entry can only accept (see the comment
// inside buildHostVerifier).
// isStrictHostKeyMode lives in diagnose.ts so the ssh_test / ssh_diagnose probe
// can honour it too (diagnose.ts cannot import this module); re-exported here.
// keyscanCommand lives in diagnose.ts (one implementation for both modules) and
// is re-exported here for callers that import it from ssh.js.
export { isStrictHostKeyMode, keyscanCommand };

/**
 * Per verifier host: [authoritative spelling, ...fallback spellings]. For port 22 that
 * is just the bare host; otherwise `[host]:port`, then the bare host. With a
 * HostKeyAlias, OpenSSH looks up the alias INSTEAD of every host name (sshconnect.c
 * get_hostfile_hostname_ipaddr), bare whatever the port: one authoritative spelling.
 */
function verifierTargets(hosts: ReadonlyArray<string>, port: number | undefined, hostKeyAlias?: string): string[][] {
  if (hostKeyAlias !== undefined) {
    const alias = knownHostsSpellings(hosts[0] ?? "", port, hostKeyAlias);
    return alias.length > 0 ? [alias] : [];
  }
  return hosts.map((h) => knownHostsSpellings(h, port)).filter((t) => t.length > 0);
}

/**
 * The authoritative entries that decide, from one lookup per verifier host (in
 * verifierTargets order). resolveConfig orders the verifier hosts [caller's host,
 * resolved HostName], and the HostName is the name OpenSSH looks up: its entries, when
 * it has any, decide alone. The caller's alias decides only when the HostName has
 * none. Taking the union instead let a stale alias line accept a key the HostName's own
 * entry rejects. With one host (no `ssh -G`, a HostKeyAlias, or alias == HostName)
 * this is simply that host's entries.
 */
function decidingEntries<E>(perTarget: ReadonlyArray<{ target: string; entries: E[] }>): Array<E & { target: string }> {
  for (let i = perTarget.length - 1; i >= 0; i--) {
    const { target, entries } = perTarget[i];
    if (entries.length > 0) return entries.map((e) => ({ ...e, target }));
  }
  return [];
}

function buildHostVerifier(
  hosts: ReadonlyArray<string>,
  port: number | undefined,
  rejection: { current: HostKeyRejection | null },
  remediation: { host: string; port: number | undefined },
  sources: { files: KnownHostsFiles; hostKeyAlias?: string } = { files: defaultKnownHostsFiles() },
  /** Why `ssh -G` ran and failed for this host (sshGUnreadable): an unknown host is then refused. */
  sshConfigFailure?: string,
): (key: Buffer, verify: (valid: boolean) => void) => void {
  const strict = isStrictHostKeyMode();
  const alias = sources.hostKeyAlias;
  const files = sources.files;
  const hostsLabel = port && port !== 22 ? `${hosts.join(" / ")} (port ${port})` : hosts.join(" / ");
  const label = alias !== undefined ? `"${alias}" (the HostKeyAlias of ${hostsLabel})` : hostsLabel;
  // Built from the RESOLVED hostname and port, not hosts[0] (the caller's alias,
  // port-less): see keyscanCommand. Under a HostKeyAlias, ssh-keyscan of the alias
  // cannot work (it is no DNS name): scan the HostName, record under the alias.
  const keyscan =
    alias !== undefined
      ? hostKeyAliasPinCommand(
          alias,
          remediation.host,
          remediation.port,
          hosts[0],
          undefined,
          firstUserKnownHostsFile(files),
        )
      : keyscanCommand(remediation.host, remediation.port, undefined, firstUserKnownHostsFile(files));
  const targets = verifierTargets(hosts, port, alias);
  // An alias that yields no lookup spelling fails CLOSED. Falling through to the
  // unknown-host branch below would accept any key (trust-always) for a host OpenSSH
  // looks up under that alias and may well find pinned.
  const aliasUnusable = alias !== undefined && targets.length === 0;
  const decide = async (key: Buffer): Promise<boolean> => {
    rejection.current = null;
    if (aliasUnusable) {
      rejection.current = {
        reason: "host-key-alias-unusable",
        message: `ssh_config sets HostKeyAlias "${alias}" for ${hostsLabel}, which cannot be looked up in known_hosts (it must be one word of printable ASCII, not starting with - # @ | or !, with no comma), so the host key cannot be checked and the connection is refused. Fix the HostKeyAlias in ssh_config.`,
      };
      return false;
    }
    // OpenSSH semantics for a non-default port. The port-qualified `[host]:port`
    // entries are AUTHORITATIVE: if any exist, they alone decide accept vs reject.
    // A bare-host entry describes whatever answers on port 22 -- often a different
    // sshd than the one on :2222 (a git server, a container) -- so it may ACCEPT a
    // key it matches, but it is never grounds for a reject: merging the two sets
    // used to turn an unknown second sshd into a hard "key-mismatch". With no
    // authoritative entry and no fallback match, the host is UNKNOWN, exactly like
    // a host absent from known_hosts (accepted, or rejected under strict mode).
    //
    // The same holds across files: every UserKnownHostsFile and GlobalKnownHostsFile is
    // read, and a `[host]:port` line in ANY of them is authoritative, as in OpenSSH,
    // which loads them all into one host-key set before deciding.
    //
    // Every lookup of a round runs at once (readKnownHostsTargetsAsync); the fallback
    // round runs only when the authoritative one found nothing, as before, so a pinned
    // host costs no extra spawns. `lookups` lives for this one handshake.
    const problems: string[] = [];
    const lookups: KnownHostsLookupCache = new Map();
    const authoritative = await readKnownHostsTargetsAsync(
      targets.map((t) => t[0]),
      files,
      lookups,
      problems,
    );
    const known: Array<KnownHostEntry & { target: string }> = decidingEntries(authoritative);
    if (known.length === 0) {
      const fallback = (
        await readKnownHostsTargetsAsync(
          targets.flatMap((t) => t.slice(1)),
          files,
          lookups,
          problems,
        )
      ).flatMap((r) => r.entries);
      if (fallback.some((e) => e.key.equals(key))) return true;
      // Fails CLOSED whatever the mode: the host's ssh_config exists and could not be
      // read, so "unknown" here may be a host pinned in a UserKnownHostsFile or under a
      // HostKeyAlias we never saw. The default files were read and pinned nothing.
      if (sshConfigFailure !== undefined) {
        const subject = remediation.host === hosts[0] ? hosts[0] : `${hosts[0]} (${remediation.host})`;
        rejection.current = {
          reason: "ssh-config-unreadable",
          message: `\`ssh -G ${hosts[0]}\` failed (${sshConfigFailure}), so the ssh_config for ${subject} -- its UserKnownHostsFile, HostKeyAlias and ProxyJump -- could not be read, and the default known_hosts files have no entry for ${label}. The host key cannot be checked, so the connection is refused. Fix the ssh_config error (run: ssh -G ${hosts[0]}), or add the key: ${keyscan}`,
        };
        return false;
      }
      if (strict) {
        const unread = problems.length > 0 ? ` (Could not read: ${problems.join("; ")}.)` : "";
        rejection.current = {
          reason: "unknown-host-strict",
          message: `no known_hosts entry for ${label}, and strict mode (SSH_MCP_STRICT_HOSTKEYS=1) requires one.${unread} Add it: ${keyscan}`,
        };
      }
      return !strict;
    }
    if (known.some((e) => e.key.equals(key))) return true;

    // Rejected -- record WHICH kind of rejection. ssh2 collapses both into the same
    // "Host denied (verification failed)" error, and sending an operator to hunt a
    // man-in-the-middle when the real cause is a missing entry for the algorithm the
    // server happened to offer costs far more than this branch does.
    const offered = hostKeyBlobType(key);
    const knownTypes = [...new Set(known.map((e) => e.type))];
    if (offered && !knownTypes.includes(offered)) {
      rejection.current = {
        reason: "algorithm-not-in-known-hosts",
        message: `the server offered a ${offered} host key, but known_hosts has only ${knownTypes.join(", ")} for ${label}. This is NOT a key mismatch -- there is no ${offered} entry to compare it against. Refresh the entry: ${keyscan}`,
      };
      return false;
    }
    // The `-R` target is the exact spelling the conflicting entry was found under
    // (`[host]:port` for a non-22 port; bare otherwise, IPv6 included). The caller's
    // port-less spelling would remove the port-22 line and leave the stale one.
    //
    // And the exact FILE: `ssh-keygen -R` edits ~/.ssh/known_hosts unless told otherwise,
    // so an entry in known_hosts2 or the global file needs its `-f`.
    //
    // And EVERY name's stale same-type entry, not only the deciding one's: once the
    // HostName's line is removed, a stale line under the alias decides next and refuses
    // the host again. A line that matches the offered key is no stale line.
    const sameType = authoritative
      .flatMap(({ target, entries }) => entries.map((e) => ({ ...e, target })))
      .filter((e) => e.type === offered && !e.key.equals(key));
    const removal = [
      ...new Set(
        (sameType.length > 0 ? sameType : known).map((e) => `ssh-keygen -R "${e.target}"${knownHostsFileFlag(e.file)}`),
      ),
    ].join(" and ");
    rejection.current = {
      reason: "key-mismatch",
      message: `the server's ${offered ?? "offered"} host key does NOT match the known_hosts entry of the same type for ${label}. This can mean a man-in-the-middle attack, or that the host was legitimately rekeyed. Verify the fingerprint out of band before removing the old entry with: ${removal}`,
    };
    return false;
  };
  // ssh2's ASYNC verifier form (ssh2 1.17 lib/client.js): return undefined and answer
  // through `verify` later; the handshake waits. The known_hosts reads are subprocesses,
  // and the sync form ran them inside the handshake with the whole event loop stopped.
  //
  // Never `async (key, verify) =>`: ssh2 treats ANY return value other than undefined as
  // the synchronous answer (`if (ret !== undefined) verify(ret)`), and a Promise is
  // truthy -- that would accept every key. And only a literal `false` denies there
  // (kex.js `permitted === false`), so the answer is always a real boolean.
  return (key: Buffer, verify: (valid: boolean) => void) => {
    decide(key).then(
      (valid) => answerVerify(verify, valid === true),
      // decide() has no throwing step today (runArgsAsync never rejects); if one appears,
      // the host is refused, never let through.
      () => answerVerify(verify, false),
    );
  };
}

// The handshake can be torn down while a lookup runs (ssh2's readyTimeout, the caller
// ending the client), and answering a dead protocol may throw from inside ssh2. Nothing is
// waiting on the answer then, so there is nothing to report.
function answerVerify(verify: (valid: boolean) => void, valid: boolean): void {
  try {
    verify(valid);
  } catch {
    // The connection is already gone.
  }
}

// Does this file even CLAIM to be a private key? Only the armor is inspected. An
// empty file carries none, and neither does a `.pub` (the classic `IdentityFile
// ~/.ssh/id_ed25519.pub` typo), a stray known_hosts, or any text file left at a
// key's path. The identity walk skips whatever fails this WHETHER OR NOT an agent
// is configured -- unlike the ssh2-parse skip below, this one is not a heuristic
// about which credential to prefer: such a file is not a key in any format, so
// offering it can only shadow the real key further down the list and hand ssh2
// bytes it must error on.
//
// The marker set is deliberately WIDER than what ssh2 can parse (PKCS#8 and the
// PuTTY header included). The question here is "is a key present at all", not "will
// ssh2 like it" -- with no agent, a file that genuinely holds a key should reach
// ssh2 so that ITS error is what the user sees, rather than vanishing behind a
// silent skip (with an agent, ssh2CanUseKey asks the second question). A
// zero-byte file needs no special case: it carries no marker, so it fails here like
// any other non-key.
const PRIVATE_KEY_MARKER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
function looksLikePrivateKey(content: Buffer): boolean {
  const text = content.toString("utf8");
  return PRIVATE_KEY_MARKER.test(text) || text.trimStart().startsWith("PuTTY-User-Key-File-");
}

// Can ssh2 actually USE this file as `privateKey` with no passphrase? Answered by
// ssh2's own parser, run the same way Client.connect() runs it (ssh2
// lib/client.js, the `this.config.privateKey` block): `parseKey` RETURNS -- never
// throws -- an Error for anything it cannot take, and connect() turns that into a
// synchronous "Cannot parse privateKey" throw; a success is a parsed key (an array
// of one for the openssh-key-v1 format), and connect() still throws if that key has
// no private half. Mirroring both checks here means the walk skips exactly what
// connect() would die on.
//
// What lands on the Error side: an encrypted key (OpenSSH v1, traditional PEM,
// PPK v2 -- parseKey bails with "no passphrase given" BEFORE any KDF runs, so the
// trial costs no bcrypt rounds); a malformed or truncated container; and formats
// ssh2 has no parser for at all -- PKCS#8 "BEGIN PRIVATE KEY" (its PEM parser takes
// RSA/DSA/EC armor only), FIDO sk-* keys in an otherwise ordinary openssh-key-v1
// container ("Unsupported OpenSSH private key type"), PuTTY v3, and PuTTY v2 for
// anything but ssh-rsa/ssh-dss. The caller consults this ONLY when an agent is
// configured: a hardware-key user's `id_ed25519_sk` at the head of the list would
// otherwise kill every connect the agent alone would have completed. With no agent
// the file is loaded regardless and ssh2's own error is the one the user sees.
// Nothing about the key is logged or kept; the parsed object is dropped here.
//
// The parser is loaded by the same two routes as loadSsh2Constants, NOT as
// `import { utils } from "ssh2"`: ssh2's index.js exports `utils: { ... }` as an
// object literal, which Node's CJS named-export detection cannot see, so that
// import is a SyntaxError in the published ESM dist. If neither route loads it the
// answer is "usable" -- the pre-trial behavior, where ssh2 reports its own error.
type Ssh2ParsedKey = { getPrivatePEM(): string | null };
type Ssh2ParseKey = (data: Buffer) => Error | Ssh2ParsedKey | Ssh2ParsedKey[];
let ssh2ParseKey: Ssh2ParseKey | null | undefined;
function loadSsh2ParseKey(): Ssh2ParseKey | null {
  if (ssh2ParseKey !== undefined) return ssh2ParseKey;
  let mod: { parseKey?: unknown } | null = null;
  try {
    // Route 1 -- keep the specifier a LITERAL (see loadSsh2Constants).
    mod = require("ssh2/lib/protocol/keyParser.js");
  } catch {
    try {
      mod = createRequire(import.meta.url)("ssh2/lib/protocol/keyParser.js");
    } catch {
      mod = null;
    }
  }
  ssh2ParseKey = typeof mod?.parseKey === "function" ? (mod.parseKey as Ssh2ParseKey) : null;
  return ssh2ParseKey;
}

function ssh2CanUseKey(content: Buffer): boolean {
  const parseKey = loadSsh2ParseKey();
  if (!parseKey) return true;
  try {
    const parsed = parseKey(content);
    if (parsed instanceof Error) return false;
    const key = Array.isArray(parsed) ? parsed[0] : parsed;
    return key !== undefined && key.getPrivatePEM() !== null;
  } catch {
    return false;
  }
}

/** `code` of the error the connection path throws for a host it refuses to look up or dial. */
export const INVALID_HOST_ERROR_CODE = "ERR_SSH_MCP_INVALID_HOST";

// Longest prefix of a rejected host echoed back. The value is caller input of any
// length; the message only needs enough of it to recognise.
const REJECTED_HOST_ECHO_MAX = 64;

/**
 * Thrown by `resolveConfig` (and so by `connect`, `ConnectionPool.acquire` and every
 * tool built on them) when the host fails `isValidSshHost`, and by `connectWithProxy`
 * when a ProxyJump hop does. It is an INPUT error, raised before `ssh -G` is spawned or
 * anything is dialed, so `enhanceSshError` passes it through untouched: the SSH
 * environment diagnostics describe this machine's agent and keys, which are not why a
 * call naming `-oProxyCommand=x` failed. The rejected value is echoed JSON-quoted (so
 * a control character or a newline cannot forge extra lines) and truncated.
 */
export class InvalidHostError extends Error {
  readonly code = INVALID_HOST_ERROR_CODE;
  /** The rejected value, verbatim. */
  readonly host: string;
  constructor(
    host: string,
    options?: { role?: string; context?: string; refusedBefore?: string; suggestion?: string },
  ) {
    const text = String(host);
    const shown =
      text.length > REJECTED_HOST_ECHO_MAX
        ? `${JSON.stringify(text.slice(0, REJECTED_HOST_ECHO_MAX))}... (${text.length} characters)`
        : JSON.stringify(text);
    const role = options?.role ?? "SSH host";
    const context = options?.context ? ` ${options.context}` : "";
    const refusedBefore = options?.refusedBefore ?? "any ssh_config lookup or connection";
    // `suggestion` replaces the host advice when the refused value is not a host (a
    // username starting with `-`, see resolveConfig); it shares this class so that
    // enhanceSshError passes it through as the same kind of input error.
    const suggestion = options?.suggestion ?? INVALID_SSH_HOST_SUGGESTION;
    super(`Invalid ${role} ${shown}${context}: refused before ${refusedBefore}. ${suggestion}`);
    this.name = "InvalidHostError";
    this.host = text;
  }
}

/** True for the connection path's invalid-host rejection. Checks `code`, like isPoolFullError. */
export function isInvalidHostError(err: unknown): err is InvalidHostError {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === INVALID_HOST_ERROR_CODE;
}

export function resolveConfig(
  config: SSHConfig,
  /**
   * `ignoreProxyCommand`: the caller has its own route for this host (connectWithProxy's
   * non-last ProxyJump hop), so the ssh_config ProxyCommand is not expanded at all --
   * expanding it could refuse (ProxyUseFdpass, %C, an unsafe %r) a command that would
   * never run.
   */
  options: { ignoreProxyCommand?: boolean } = {},
): ResolvedConfig {
  // The connection path's single input gate. Every way in -- connect(), each pool
  // acquire (so every remote tool), and connectWithProxy's hops -- resolves through
  // here, so a host such as `-oProxyCommand=x` or `host:22` is refused before the
  // `ssh -G` spawn, before the known_hosts reads, and before DNS. Only the CALLER's
  // host is checked: the HostName `ssh -G` resolves it to is the operator's own config
  // and is dialed as given.
  if (!isValidSshHost(config.host)) throw new InvalidHostError(config.host);
  // A login starting with `-` is no login: ssh refuses it, and in any argv it would be
  // an option. Refused here, before `ssh -G -l` is spawned, rather than dropped from the
  // lookup and dialed anyway.
  if (config.username?.startsWith("-")) {
    throw new InvalidHostError(config.username, {
      role: "SSH username",
      refusedBefore: "any ssh_config lookup or connection",
      suggestion: "A username cannot start with a hyphen.",
    });
  }

  // Resolve SSH config for the host (hostname aliases, user, port, identity files, proxy)
  // with the caller's own username and port, as `ssh -l user -p port host` would: a
  // `Match user` block and the %r / %p in IdentityAgent depend on them.
  const sshGTarget = { user: config.username || undefined, port: config.port };
  const sshConfig = resolveFromSshConfig(config.host, sshGTarget);
  // ssh RAN and failed (not "ssh is not installed"): the verifier fails closed, see buildHostVerifier.
  const sshConfigFailure = sshConfig ? undefined : sshConfigUnreadable(config.host, sshGTarget);

  const port = config.port || (sshConfig ? Number.parseInt(sshConfig.port, 10) : 22);
  // Dedupe on the unbracketed form, not the raw string: `ssh -G '[::1]'` answers
  // `hostname ::1`, so the two spellings of one IPv6 literal would otherwise both
  // land here and every known_hosts lookup would run (and report) twice.
  // The known_hosts files and HostKeyAlias come from the same `ssh -G` answer; without
  // one, OpenSSH's default files (the first looked up exactly as before files were read).
  const knownHosts = {
    files: sshConfig?.knownHostsFiles ?? defaultKnownHostsFiles(),
    ...(sshConfig?.hostKeyAlias !== undefined ? { hostKeyAlias: sshConfig.hostKeyAlias } : {}),
  };
  const verifierHosts: string[] = [];
  const seenHosts = new Set<string>();
  for (const candidate of [config.host, sshConfig?.hostname]) {
    if (!candidate) continue;
    const canonical = unbracketHost(candidate);
    if (seenHosts.has(canonical)) continue;
    seenHosts.add(canonical);
    verifierHosts.push(candidate);
  }
  const hostKeyRejection: { current: HostKeyRejection | null } = { current: null };
  // A bracketed IPv6 literal is dialed bare: the brackets are URL / ssh_config
  // spelling, and the resolver refuses them (`[fe80::1%eth0]` is ENOTFOUND). `ssh -G`
  // already answers the bare form when it runs; this covers the case it does not --
  // a zone id, which isValidHostname's bracket form refuses, or no ssh client at all.
  const dialHost = sshConfig?.hostname || bracketedIpv6Inner(config.host) || config.host;
  // Username fallback chain: explicit > ssh_config User > $USER/$USERNAME > "root".
  // The trailing "root" is a last-ditch default for env-stripped contexts (containers
  // without USER/USERNAME and without ssh installed for `ssh -G` to provide a user).
  // In those cases the SSH server's "Permission denied" is the source of truth -- we
  // don't try to second-guess it client-side.
  const connectConfig: ConnectConfig = {
    host: dialHost,
    port,
    username: config.username || sshConfig?.user || process.env.USER || process.env.USERNAME || "root",
    keepaliveInterval: 15_000,
    keepaliveCountMax: 3,
    hostVerifier: buildHostVerifier(
      verifierHosts,
      port,
      hostKeyRejection,
      { host: dialHost, port },
      knownHosts,
      sshConfigFailure,
    ),
  };

  // ProxyCommand, expanded now (not at dial time) so the pool key can fold in the exact
  // command: two aliases with one HostName behind different tunnels must not share a
  // connection. Throws ProxyCommandError for a configuration we must not run.
  const proxyCommand =
    sshConfig?.proxyCommand && !options.ignoreProxyCommand
      ? expandProxyCommand(sshConfig.proxyCommand, {
          host: String(connectConfig.host),
          originalHost: config.host,
          port,
          remoteUser: String(connectConfig.username),
          remoteUserFromCaller: Boolean(config.username),
          hostKeyAlias: sshConfig.hostKeyAlias,
          useFdpass: sshConfig.proxyUseFdpass,
        })
      : undefined;

  // Prefer the host-key algorithms we already have a known_hosts entry for, the way
  // OpenSSH orders HostKeyAlgorithms from known_hosts. Without this, a host whose
  // only known_hosts line is ecdsa but whose server would rather offer ed25519 gets
  // rejected by the verifier as though it were a MITM. The order is a permutation of
  // ssh2's defaults -- nothing is removed, so this can only change WHICH valid key we
  // are offered, never whether a host can be reached.
  //
  // LAZY on purpose. Computing it reads known_hosts through `ssh-keygen -F`: one
  // subprocess spawn per verifier host, two targets each when the port is not 22.
  // resolveConfig() runs on EVERY pool acquire -- including a hit on an already-warm
  // pooled connection, which returns before any dial and can never use the answer --
  // so computing it here charged every tool call for a value only the dial path reads
  // (measured ~235ms per spawn; the short TTL memo below does not cover a tool-call
  // cadence slower than a few seconds). This is exactly the cost sshConfigCache above
  // exists to keep off that path. `connectWithProxy` invokes this thunk immediately
  // before dialing, so the work lands on the connection it can actually influence.
  //
  // The lookups are awaited, not run synchronously, and the thunk hands back the SAME
  // promise on every call: one dial, one lookup (the pool may retry on `resolved`), and a
  // retry still waits for the order before it dials.
  let algorithmsApplied: Promise<void> | undefined;
  const applyHostKeyAlgorithms = (): Promise<void> => {
    algorithmsApplied ??= cachedKnownHostTypes(verifierHosts, port, knownHosts)
      .then((types) => {
        const algorithmOrder = hostKeyAlgorithmOrder(types);
        if (algorithmOrder) {
          // Safe by construction: every element came out of ssh2's own default list.
          connectConfig.algorithms = { serverHostKey: algorithmOrder as ServerHostKeyAlgorithm[] };
        }
      })
      // A failed ordering must not stay cached as a rejection and fail every later dial
      // on this config: fall back to ssh2's default order, as the old sync path did.
      .catch(() => {});
    return algorithmsApplied;
  };

  // Auth resolution. An EXPLICIT credential short-circuits everything else, in
  // this order -- that is the predictable way to force one specific method:
  //
  //   1. privateKeyPath -- read from disk; nothing else is offered.
  //   2. password.
  //
  // With neither, we offer what OpenSSH offers, which is NOT a first-match-wins
  // chain: the agent and an on-disk identity are set TOGETHER and ssh2 presents
  // both, letting the server pick.
  //
  //   3. the agent (explicit `agent`, else ssh_config IdentityAgent -- where `none`
  //      offers no agent at all -- else $SSH_AUTH_SOCK, else the Windows OpenSSH
  //      named pipe; see resolveAgentSocket), AND
  //   4. the ssh_config IdentityFile list, else
  //   5. the default key paths (~/.ssh/id_ed25519, id_rsa, id_ecdsa).
  //
  // First-match-wins applies WITHIN 4/5 -- the first USABLE key file in the list is
  // the one loaded -- but step 3 never suppresses them. "Usable" is doing real work
  // there: a candidate that carries no private-key armor at all is passed over, as
  // is one ssh2 cannot parse when an agent is configured. Both filters live
  // on that branch; see the comment there.
  const home = homedir();
  let auth: NonNullable<ResolvedConfig["auth"]>;
  if (config.privateKeyPath) {
    const keyFile = expandTilde(config.privateKeyPath, home);
    connectConfig.privateKey = readFileSync(keyFile);
    auth = { source: "privateKeyPath", keyFile };
  } else if (config.password) {
    connectConfig.password = config.password;
    auth = { source: "password" };
  } else {
    auth = { source: "default" };
    const agent = resolveAgentSocket(config.agent, sshConfig?.identityAgent, home);
    const agentSock = agent.sock;
    if (agent.identityAgent !== undefined) auth.identityAgent = agent.identityAgent;
    if (agentSock) {
      connectConfig.agent = agentSock;
    }

    // Also load an on-disk key (SSH config identity files, else the default key
    // paths) so the documented "agent + config identity + default keys" offer stays
    // reachable. The agent branch above deliberately does NOT short-circuit this --
    // and because the Windows named-pipe default above is always truthy, a
    // short-circuit would leave the identity-file/default-key steps dead on Windows
    // whenever the OpenSSH agent service is up, even with no usable key loaded in
    // it. ssh2 offers BOTH the agent keys and this privateKey, matching OpenSSH's
    // client behavior.
    //
    // The walk takes the first USABLE candidate, not merely the first READABLE one,
    // so a junk file at the head of the list cannot shadow a good key behind it:
    //
    //   absent / unreadable   -> skip; the candidate simply is not there.
    //   not key-shaped        -> skip ALWAYS, agent or not (looksLikePrivateKey).
    //                            A zero-byte file or a `.pub` is not a key in any
    //                            format, so offering it buys nothing and costs the
    //                            real key further down the list.
    //   ssh2 cannot parse it  -> skip ONLY when an agent is configured
    //                            (ssh2CanUseKey: encrypted, malformed, or a format
    //                            ssh2 lacks -- PKCS#8, FIDO sk-*, PuTTY v3). ssh2
    //                            parses `privateKey` synchronously in connect() and
    //                            throws, which would break the encrypted-key-on-disk
    //                            / decrypted-copy-in-the-agent setup and a hardware-
    //                            key user's agent alike. With no agent there is
    //                            nothing else to offer, so we load it and let ssh2
    //                            surface the passphrase (or parse) error itself.
    //
    // If every candidate is skipped, privateKey stays unset and the agent -- if
    // there is one -- is offered alone, rather than alongside bytes that can only
    // fail. First-existing-key-wins still holds; it now holds among the candidates
    // that survive these two filters.
    //
    // ssh_config IdentityFile entries also carry OpenSSH's % tokens and ${VAR}, which
    // `ssh -G` prints unexpanded. Tilde first, then tokens, in OpenSSH's order; an
    // entry the expander refuses (unknown token, unset variable) maps to null and is
    // skipped like an unreadable file -- ssh itself errors on it, we keep walking.
    //
    // %r / %p here use the caller's username / port (connectConfig), and so did the
    // IdentityAgent value `ssh -G` already expanded, since the lookup passed them as -l /
    // -p. The exception is a login ssh refuses on a command line (sshGArgs leaves it out),
    // whose IdentityAgent %r is the config User's. Known gap: %i -- localUid() says "1" on
    // win32 (Win32-OpenSSH), while an MSYS ssh first on PATH expands IdentityAgent's %i
    // with its own uid. Rare enough to leave.
    let keyPaths: Array<string | null>;
    if (sshConfig && sshConfig.identityFiles.length > 0) {
      const tokenContext = {
        home,
        localUser: localUserName(),
        localHost: hostname(),
        uid: localUid(),
        // OpenSSH lowercases the host before expansion; `ssh -G` already prints it so.
        host: String(connectConfig.host).toLowerCase(),
        originalHost: config.host,
        port,
        remoteUser: String(connectConfig.username),
        hostKeyAlias: sshConfig.hostKeyAlias,
        // %j is the LAST hop's host alone (measured: `u1@first:2,u2@second:3` -> "second").
        jumpHost: sshConfig.proxyJump ? parseJumpSpec(sshConfig.proxyJump).at(-1)?.host : undefined,
      };
      // A substituted value the CALLER controls must stay one path component: with
      // `IdentityFile ~/.ssh/%r_key`, a username of `../../x` would otherwise read any
      // local file the caller names as a key candidate. %r is the caller's only when
      // they passed `username` (an ssh_config User is the operator's own text, as
      // expandProxyCommand treats it); %n is always the caller's host, and %h / %k
      // default to it. No real host carries a separator or `..`, so vetting those three
      // costs nothing. A refused value skips the candidate, like an unknown token.
      // On Windows a `:` is refused too: `C:x` is a drive-relative path and `key:s` /
      // `key::$DATA` name an NTFS stream of `key`, so it escapes the one component as
      // surely as a separator. (No host carries one there but an IPv6 literal, which
      // Windows cannot use as a file name anyway.)
      const onWindows = process.platform === "win32";
      const confinedValue = (token: string, value: string): boolean =>
        !(["h", "n", "k"].includes(token) || (token === "r" && config.username)) ||
        !(value.includes("/") || value.includes("\\") || value.includes("..") || (onWindows && value.includes(":")));
      keyPaths = sshConfig.identityFiles.map((p) =>
        expandSshTokens(expandTilde(p, home), tokenContext, { checkValue: confinedValue }),
      );
    } else {
      keyPaths = [join(home, ".ssh", "id_ed25519"), join(home, ".ssh", "id_rsa"), join(home, ".ssh", "id_ecdsa")];
    }

    for (const keyPath of keyPaths) {
      if (keyPath === null) continue; // the expander refused it; see above
      let keyData: Buffer;
      try {
        keyData = readFileSync(keyPath);
      } catch {
        continue; // Key doesn't exist, try next
      }
      if (!looksLikePrivateKey(keyData)) continue;
      if (agentSock && !ssh2CanUseKey(keyData)) continue;
      connectConfig.privateKey = keyData;
      auth.keyFile = keyPath;
      break;
    }
  }

  return {
    connectConfig,
    proxyJump: sshConfig?.proxyJump,
    proxyCommand,
    hostKeyRejection,
    applyHostKeyAlgorithms,
    auth,
    knownHosts,
  };
}

/**
 * Expand an ssh_config ProxyCommand the way sshconnect.c expand_proxy_command does:
 * %h (resolved HostName) %n (the host as the caller gave it) %p %r %k (HostKeyAlias,
 * else %n) and %%; any other token is refused, as ssh refuses it ("unknown key").
 * `${VAR}` is left for the shell, which is where ssh leaves it.
 *
 * Every substituted value must pass proxyTokenValueIsSafe: %n and, through an absent
 * HostName, %h are the caller's host (already isValidSshHost, so this is a backstop),
 * and %r is the caller's `username`, which nothing else validates -- a login such as
 * `x;touch pwned` would otherwise be shell syntax. Same rule OpenSSH 9.6 adopted
 * (CVE-2023-51385), and the same scope: like ssh, which vets only a COMMAND-LINE user,
 * %r is vetted only when the caller supplied it (`remoteUserFromCaller`, default true).
 * An ssh_config User or the local-user default is the operator's own text and is
 * substituted as ssh substitutes it, so `User DOMAIN\svc` keeps working.
 *
 * `%` is refused in a vetted %r everywhere, and in every value on Windows: cmd.exe
 * expands `%NAME%` before it parses metacharacters. A POSIX IPv6 zone id keeps it.
 *
 * On Windows every vetted value is also ASCII-only (proxyTokenValueIsSafe's
 * `asciiOnly`): an ANSI-argv child's "best fit" conversion turns some letters into
 * quotes. An IDN host keeps working there because %h / %n / %k substitute its punycode
 * form (`bücher.de` -> `xn--bcher-kva.de`), which every resolver accepts.
 *
 * %p must be an integer 1..65535: ctx.port is typed a number, but a library caller can
 * hand resolveConfig a string, and %p is otherwise text spliced into a shell command.
 */
export function expandProxyCommand(
  template: string,
  ctx: {
    host: string;
    originalHost: string;
    port: number;
    remoteUser: string;
    /** False when remoteUser came from ssh_config or the local user, not the caller. */
    remoteUserFromCaller?: boolean;
    hostKeyAlias?: string;
    useFdpass?: boolean;
  },
): string {
  if (ctx.useFdpass) {
    throw new ProxyCommandError(
      `ProxyCommand ${JSON.stringify(template)} is configured with ProxyUseFdpass yes, which hands the connection back as a passed file descriptor; ssh-mcp cannot receive one. Set ProxyUseFdpass no for this host (the command must then relay the connection over its stdin/stdout).`,
      { command: template },
    );
  }
  const onWindows = process.platform === "win32";
  const hostText = (value: string): string =>
    onWindows && isInternationalHostname(value) ? domainToASCII(value) : value;
  let unsafe: { token: string; value: string } | null = null;
  const expanded = expandSshTokens(
    template,
    {
      // %h %n %p %r %k are the only fields reachable with PROXY_COMMAND_TOKENS; the
      // local-side fields are required by the type and never read.
      home: "",
      localUser: "",
      localHost: "",
      uid: "",
      host: hostText(ctx.host),
      originalHost: hostText(ctx.originalHost),
      port: ctx.port,
      remoteUser: ctx.remoteUser,
      hostKeyAlias: ctx.hostKeyAlias === undefined ? undefined : hostText(ctx.hostKeyAlias),
    },
    {
      tokens: PROXY_COMMAND_TOKENS,
      envVars: false,
      checkValue: (token, value) => {
        if (token === "p") {
          const port = Number(value);
          if (/^[0-9]+$/.test(value) && Number.isInteger(port) && port >= 1 && port <= 65535) return true;
          unsafe = { token, value };
          return false;
        }
        if (token === "r" && ctx.remoteUserFromCaller === false) return true;
        // A login never needs `%`; a host only for a zone id, which cmd.exe would read
        // as the start of a %VAR% expansion.
        if (proxyTokenValueIsSafe(value, { allowPercent: token !== "r" && !onWindows, asciiOnly: onWindows })) {
          return true;
        }
        unsafe = { token, value };
        return false;
      },
    },
  );
  if (expanded === null) {
    const bad = unsafe as { token: string; value: string } | null;
    throw new ProxyCommandError(
      bad?.token === "p"
        ? `ProxyCommand ${JSON.stringify(template)} from ssh_config was not run: %p would substitute ${JSON.stringify(bad.value)}, which is not a port number (an integer from 1 to 65535).`
        : bad
          ? `ProxyCommand ${JSON.stringify(template)} from ssh_config was not run: %${bad.token} would substitute ${JSON.stringify(bad.value)}, which contains characters a shell would interpret (allowed: ${
              onWindows ? "ASCII letters, digits" : "letters, digits"
            } and . _ @ : + -${bad.token === "r" || onWindows ? "" : ", %"}, no leading -).`
          : `ProxyCommand ${JSON.stringify(template)} from ssh_config uses a token ssh does not expand there (ProxyCommand accepts %h %k %n %p %r and %%), or ends in a lone %.`,
      { command: template },
    );
  }
  return expanded;
}

// Short TTL cache for the non-host-specific diagnostic checks. Under a burst of
// concurrent failures (say, 20 parallel tool calls when the agent is down) these
// checks spawn processes repeatedly — `ssh-add -l`, filesystem scans — even though
// the answer hasn't changed. Host-specific checks (`checkSshConfig`, `checkKnownHosts`)
// still run every time because they can legitimately differ per host.
const DIAG_CACHE_TTL_MS = 2000;
// The agent check is cached as its PROMISE: with the probe awaited, a burst of concurrent
// failures would otherwise all miss the cache together and each spawn its own `ssh-add -l`.
let diagAgentCache: { at: number; result: Promise<DiagnosticResult> } | null = null;
let diagKeysCache: { at: number; result: DiagnosticResult } | null = null;

function cachedAgentCheck(): Promise<DiagnosticResult> {
  const now = Date.now();
  if (diagAgentCache && now - diagAgentCache.at < DIAG_CACHE_TTL_MS) {
    return diagAgentCache.result;
  }
  // A pending probe counts as fresh (at = +Infinity) and the TTL starts when it settles:
  // `ssh-add -l` can run up to its timeout, far past the TTL, and stamping at the start
  // would let a burst during that wait each spawn their own.
  const entry = { at: Number.POSITIVE_INFINITY, result: Promise.resolve(checkSshAgent()) };
  diagAgentCache = entry;
  const stamp = () => {
    entry.at = Date.now();
  };
  entry.result.then(stamp, stamp);
  return entry.result;
}

function cachedKeysCheck(): DiagnosticResult {
  const now = Date.now();
  if (diagKeysCache && now - diagKeysCache.at < DIAG_CACHE_TTL_MS) {
    return diagKeysCache.result;
  }
  const result = checkSshKeys();
  diagKeysCache = { at: now, result };
  return result;
}

/**
 * What kind of failure a connection error is, which decides the local checks that
 * can explain it (see formatDiagnostics):
 *
 *   network  -- the server was never reached, or stopped answering: refused, DNS,
 *               unreachable, timed out, or a ProxyJump hop could not open the
 *               forwarded channel. This machine's agent and keys cannot cause it.
 *   host-key -- our hostVerifier turned the server's key down.
 *   auth     -- the server was reached and refused every credential offered, or a
 *               credential could not be used at all (unparseable key file, an agent
 *               that did not answer).
 *   unknown  -- anything else; gets the full set of checks, as before.
 */
export type SshFailureKind = "network" | "host-key" | "auth" | "unknown";

const NETWORK_ERROR_CODES: ReadonlySet<string> = new Set([
  "ECONNREFUSED",
  "ECONNRESET",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "EHOSTDOWN",
  "ENETUNREACH",
  "ENETDOWN",
]);
const NETWORK_CODE_IN_MESSAGE = new RegExp(`\\b(?:${[...NETWORK_ERROR_CODES].join("|")})\\b`);

/**
 * Classify a connection failure. ssh2 tags every error it emits with a `level`, and
 * that tag is read FIRST: it is the only thing that tells an agent socket that
 * refused (`level: "agent"`, possibly with code ECONNREFUSED or ENOENT) from a server
 * that refused (`level: "client-socket"`). ssh2 tries the agent last, after any key
 * file, and our config enables nothing after it, so an agent-level error that ends a
 * dial means authentication failed -- settleConnection waits past it (ssh2 may still
 * succeed with the next agent key) and, if ssh2 then gives up, rejects with it rather
 * than ssh2's generic "All configured authentication methods failed". Codes and message text are the
 * fallback for errors that carry no level (a ProxyJump channel failure, a
 * privateKey ssh2 could not parse, an error built elsewhere).
 */
export function classifySshFailure(err: unknown, resolved?: ResolvedConfig): SshFailureKind {
  if (resolved?.hostKeyRejection?.current) return "host-key";
  if (typeof err !== "object" || err === null) return "unknown";
  const { level, code, message } = err as { level?: unknown; code?: unknown; message?: unknown };
  const text = typeof message === "string" ? message : "";

  // A ProxyCommand that would not start, was refused, or died before the handshake:
  // the server was never reached, so the agent/key checks have nothing to explain.
  if (isProxyCommandError(err)) return "network";
  // An established connection that could not open a channel (it dropped, or the server
  // refused the channel): authentication already succeeded on it, so the agent/key
  // checks would only bury the answer. See preChannelFailureClient.
  if (preChannelFailureClient(err)) return "network";
  if (level === "agent" || level === "client-authentication") return "auth";
  if (level === "client-socket" || level === "client-dns" || level === "client-timeout") return "network";
  if (text.startsWith("Host denied (verification failed)")) return "host-key";
  if (
    text.startsWith("All configured authentication methods failed") ||
    text.startsWith("Cannot parse privateKey") ||
    text.startsWith("privateKey value does not contain a (valid) private key")
  ) {
    return "auth";
  }
  if (typeof code === "string" && NETWORK_ERROR_CODES.has(code)) return "network";
  if (
    text.startsWith("Timed out while waiting for handshake") ||
    text.startsWith("(SSH) Channel open failure") ||
    NETWORK_CODE_IN_MESSAGE.test(text)
  ) {
    return "network";
  }
  return "unknown";
}

/** What `formatDiagnostics` knows about the failure it is describing. */
export interface DiagnosticsContext {
  /** From `classifySshFailure`. Omitted means "unknown": every check runs. */
  kind?: SshFailureKind;
  /** The failed connection's resolved config, when resolution got that far. */
  resolved?: ResolvedConfig;
}

// Does checkSshAgent describe the agent this connection actually offered? It probes
// SSH_AUTH_SOCK (falling back to the Windows pipe), so it does for the default offer,
// and not for an explicit `agent` elsewhere or for a privateKeyPath / password call,
// which offers no agent at all. A hand-built ResolvedConfig (no `auth`) is assumed
// default, like the pre-classification behaviour.
function offeredAgentIsProbed(resolved: ResolvedConfig | undefined): boolean {
  if (!resolved?.auth) return true;
  if (resolved.auth.source !== "default") return false;
  const offered = resolved.connectConfig.agent;
  // None offered (no SSH_AUTH_SOCK, not Windows): the check says why, which is relevant.
  // But not when ssh_config's IdentityAgent switched the agent off (`none`, or a `$VAR`
  // that is unset): the probe would describe SSH_AUTH_SOCK, which was never offered.
  if (offered === undefined) return resolved.auth.identityAgent === undefined;
  if (typeof offered !== "string") return false;
  const sock = process.env.SSH_AUTH_SOCK;
  if (sock) return offered === sock;
  return process.platform === "win32" && isWindowsAgentPipe(offered);
}

// ssh2 accepts either slash direction for a pipe, and IdentityAgent commonly spells it
// `//./pipe/openssh-ssh-agent`, so both name the default Windows agent.
function isWindowsAgentPipe(agent: string): boolean {
  return agent.replace(/\//g, "\\").toLowerCase() === WINDOWS_AGENT_PIPE;
}

/** How the agent the connection offered is named in the auth-failure note. */
function offeredAgentLabel(agent: string): string {
  if (agent === process.env.SSH_AUTH_SOCK) return `SSH_AUTH_SOCK (${JSON.stringify(agent)})`;
  if (isWindowsAgentPipe(agent)) return `the Windows OpenSSH agent pipe (${agent})`;
  return JSON.stringify(agent);
}

/** One line naming who authenticated with what, so an auth failure says what was tried. */
function describeAuthOffer(resolved: ResolvedConfig): string | null {
  const { auth, connectConfig } = resolved;
  if (!auth) return null;
  const user = JSON.stringify(String(connectConfig.username ?? ""));
  const target = `${connectConfig.host} port ${connectConfig.port ?? 22}`;
  let offered: string;
  if (auth.source === "password") {
    offered = "the password given (no key, no agent)";
  } else if (auth.source === "privateKeyPath") {
    offered = `only the key file ${JSON.stringify(auth.keyFile ?? "")} given as privateKeyPath (no agent)`;
  } else {
    const items: string[] = [];
    if (typeof connectConfig.agent === "string") items.push(`the agent at ${offeredAgentLabel(connectConfig.agent)}`);
    if (auth.keyFile) items.push(`the key file ${JSON.stringify(auth.keyFile)}`);
    offered = items.length > 0 ? items.join(" and ") : "nothing: no agent and no usable key file was found";
    // Say when ssh_config chose the agent: an IdentityAgent path, `none`, or an unset
    // `$VAR` is otherwise indistinguishable from "this machine has no agent".
    if (auth.identityAgent !== undefined) {
      offered += ` (agent chosen by IdentityAgent ${JSON.stringify(auth.identityAgent)} in ssh_config)`;
    }
  }
  return `[INFO] Authentication: user ${user} at ${target} offered ${offered}.`;
}

/** One line naming what was actually dialed, so a network failure says where it went. */
function describeDialTarget(host: string, resolved: ResolvedConfig): string | null {
  const dialHost = resolved.connectConfig.host;
  if (!dialHost) return null;
  // Through a ProxyCommand nothing is dialed: the command carries the bytes, and the
  // HostName / port are only what it was told (%h / %p). Say so, and name the command,
  // since that is where a failure most likely is.
  let line = resolved.proxyCommand
    ? `[INFO] Target: ${dialHost} port ${resolved.connectConfig.port ?? 22}`
    : `[INFO] Target: dialed ${dialHost} port ${resolved.connectConfig.port ?? 22}`;
  // Case-insensitive: hostnames are, and `ssh -G` lowercases the HostName it prints,
  // so a plain `Example.COM` with no ssh_config entry comes back as example.com.
  if (unbracketHost(dialHost).toLowerCase() !== unbracketHost(host).toLowerCase()) {
    line += ` for ${JSON.stringify(host)} (its HostName from ssh_config)`;
  }
  if (resolved.proxyJump) {
    line += `, through ProxyJump ${JSON.stringify(resolved.proxyJump)} from ssh_config, so the failure may be on that hop`;
  } else if (resolved.proxyCommand) {
    line += `, reached through ProxyCommand ${JSON.stringify(resolved.proxyCommand)} from ssh_config (not dialed directly), so the failure may be in that command or beyond it`;
  }
  return `${line}.`;
}

/**
 * The local checks that can explain a failure of the given kind, non-ok ones first
 * by relevance, then suggested fixes. Fast local checks only -- no connectivity
 * re-test, which would add seconds.
 *
 *   network  -- the dial target (resolved HostName / port / ProxyJump) and an
 *               unreadable ~/.ssh/config. No agent, key or known_hosts check, and so
 *               no ssh-add / ssh-keygen spawn: none of them can refuse a TCP connect.
 *   host-key -- nothing when the verifier recorded why (enhanceSshError prints that,
 *               and it is already the known_hosts answer, remedy included); otherwise
 *               the Known Hosts check.
 *   auth     -- the agent check (only when it describes the agent this connection
 *               offered, with a note saying so), the keys check (only for the default
 *               offer), then what was offered as whom.
 *   unknown  -- every check, as before classification existed.
 *
 * When `context.resolved.failedJumpHop` is set the target was never reached: a
 * `Jump host` line names the hop that failed, and every section above describes
 * THAT hop -- its dial target, its credentials (a bastion offers the default agent
 * and key even when the target was called with a password) and its known_hosts
 * entry -- instead of the target's.
 *
 * `dial` is the RESOLVED hostname and port when the caller has them; it steers the
 * known_hosts lookup and the ssh-keyscan suggestion, which must name what
 * ssh-keyscan can actually reach -- see keyscanCommand. It defaults to
 * `context.resolved`'s, and is ignored for a failed jump hop, whose own resolved
 * config is the one that was dialed.
 */
export async function formatDiagnostics(
  host: string,
  dial?: { host: string; port?: number },
  context: DiagnosticsContext = {},
): Promise<string> {
  const kind = context.kind ?? "unknown";
  const jump = context.resolved?.failedJumpHop;
  // The connection the failure happened on, and the name it was asked for by.
  const resolved = jump?.resolved ?? context.resolved;
  const subjectHost = jump?.host ?? host;
  const target =
    (jump ? undefined : dial) ??
    (resolved?.connectConfig.host
      ? { host: resolved.connectConfig.host, port: resolved.connectConfig.port as number | undefined }
      : undefined);
  try {
    const parts: string[] = [];
    const suggestions: string[] = [];
    // A recorded host-key rejection already names the jump host (connectWithProxy
    // labels it), and that rejection alone is the host-key answer.
    if (jump && !(kind === "host-key" && resolved?.hostKeyRejection?.current)) {
      parts.push(
        `[INFO] Jump host: the connection failed on ProxyJump hop ${JSON.stringify(jump.label)}, so ${JSON.stringify(host)} was never reached; the lines below describe that hop.`,
      );
    }
    const report = (name: string, check: DiagnosticResult, note?: string) => {
      if (check.status === "ok") return false;
      parts.push(`[${check.status.toUpperCase()}] ${name}: ${check.message}${note ? ` ${note}` : ""}`);
      return true;
    };

    const agentSection = async (forAuth: boolean) => {
      const agent = await cachedAgentCheck();
      const offered = resolved?.connectConfig.agent;
      // Why it matters HERE: the agent that failed the check is the one this
      // connection's authentication went to, so it got no agent key.
      const who = jump ? `The connection to jump host ${JSON.stringify(jump.label)}` : "This connection";
      const note =
        forAuth && typeof offered === "string"
          ? `${who} offered the agent at ${offeredAgentLabel(offered)} for authentication, so no agent key was tried.`
          : undefined;
      if (!report("SSH Agent", agent, note)) return;
      if (agent.status === "error") suggestions.push(agentStartSuggestion());
      // A stale SSH_AUTH_SOCK beside a live Windows agent is a warning too, and loading
      // a key is not its fix -- the check's own message names the real one.
      if (agent.status === "warning" && agent.message.includes("no keys loaded")) {
        suggestions.push("Load a key: ssh-add ~/.ssh/id_ed25519");
      }
    };
    const keysSection = () => {
      const keys = cachedKeysCheck();
      if (report("SSH Keys", keys) && keys.status === "error") {
        suggestions.push('Generate a key: ssh-keygen -t ed25519 -C "your@email.com"');
      }
    };
    const configSection = () => {
      report("SSH Config", checkSshConfig(subjectHost));
    };
    const knownHostsSection = async () => {
      // known_hosts records the RESOLVED name and port, and the verifier also accepts an
      // entry under the caller's ssh_config alias -- so the check gets the alias too, as
      // diagnose() passes it -- and the same files and HostKeyAlias the verifier read.
      const checkHost = target?.host ?? subjectHost;
      const checkPort = target?.port ?? 22;
      const sources = resolved?.knownHosts;
      const known = await checkKnownHosts(checkHost, checkPort, subjectHost !== checkHost ? [subjectHost] : [], {
        files: sources?.files,
        hostKeyAlias: sources?.hostKeyAlias,
        callerHost: subjectHost,
      });
      if (report("Known Hosts", known) && known.status === "warning") {
        suggestions.push(
          `Add host key: ${
            sources?.hostKeyAlias !== undefined
              ? hostKeyAliasPinCommand(
                  sources.hostKeyAlias,
                  checkHost,
                  checkPort,
                  subjectHost,
                  undefined,
                  firstUserKnownHostsFile(sources.files),
                )
              : keyscanCommand(checkHost, target?.port, undefined, firstUserKnownHostsFile(sources?.files))
          }`,
        );
      }
    };

    switch (kind) {
      case "network": {
        const line = resolved ? describeDialTarget(subjectHost, resolved) : null;
        if (line) parts.push(line);
        configSection();
        break;
      }
      case "host-key":
        if (!resolved?.hostKeyRejection?.current) await knownHostsSection();
        break;
      case "auth": {
        if (offeredAgentIsProbed(resolved)) await agentSection(true);
        if (!resolved?.auth || resolved.auth.source === "default") keysSection();
        const line = resolved ? describeAuthOffer(resolved) : null;
        if (line) parts.push(line);
        break;
      }
      default:
        await agentSection(false);
        keysSection();
        configSection();
        await knownHostsSection();
    }

    if (suggestions.length > 0) {
      parts.push(`Suggested fixes: ${suggestions.join(" | ")}`);
    }

    return parts.length > 0 ? parts.join("\n") : "";
  } catch {
    return "";
  }
}

/** Message of the error a dial settles with when the transport closes before `ready` with no error of its own. */
export const CLOSED_BEFORE_HANDSHAKE_MESSAGE = "Connection closed before the SSH handshake completed";

/**
 * True for an error ssh2 emits and then RECOVERS from by trying the next key or method:
 * an agent that failed to connect or sign (`level: "agent"`, followed by tryNextAuth /
 * tryNextAgentKey in ssh2 1.17 lib/client.js), or a local key that failed to sign
 * (`level: "client-authentication"`, "Error signing data with key" / "Error while signing
 * with key", followed by tryNextAuth). ssh2's own terminal auth error, "All configured
 * authentication methods failed", carries the same level and is NOT recoverable: ssh2
 * ends the connection right after it.
 */
function isRecoverableAuthError(err: unknown): boolean {
  if (typeof err !== "object" || err === null) return false;
  const { level, message } = err as { level?: unknown; message?: unknown };
  if (level === "agent") return true;
  return (
    level === "client-authentication" &&
    typeof message === "string" &&
    !message.startsWith("All configured authentication methods failed")
  );
}

/**
 * Starts `client` (via `start`, which calls client.connect) and settles once: resolve on
 * `ready`, reject on a terminal error or on `close` before `ready`. Shared by connectRaw
 * and connectWithProxy's tunnel, which used to settle on `ready` / the FIRST `error` only:
 *
 * - A recoverable auth error (isRecoverableAuthError) does not settle. ssh2 goes on to the
 *   next agent key or method and can still reach `ready` -- OpenSSH connects there too.
 *   Rejecting on it reported an auth failure for a connection ssh2 then completed, and left
 *   that authenticated Client open with nobody holding it. If authentication does fail in
 *   the end, the rejection carries the FIRST recoverable error (the specific cause, e.g.
 *   "Failed to connect to agent") rather than ssh2's generic "All configured authentication
 *   methods failed" -- but only when the terminal error IS that auth failure: a non-auth
 *   error, or a bare close, settles as itself (a network failure, below).
 * - `close` before `ready` rejects. A server that sends its banner and then closes makes
 *   ssh2 emit `close` with no error ("Connection lost before handshake" fires only BEFORE a
 *   banner) and clear its own readyTimeout, so nothing else would ever settle the dial.
 *   Tagged `level: "client-socket"` so classifySshFailure calls it a network failure.
 * - Every rejection ends the client, so a failed dial leaves nothing open.
 *
 * The listeners stay attached after settling: a later `error` must never be unhandled.
 */
function settleConnection(client: Client, start: () => void, onFail?: () => void): Promise<Client> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let recovered: unknown;
    const fail = (terminal: unknown) => {
      if (settled) return;
      settled = true;
      try {
        client.end();
      } catch {
        // already ended
      }
      onFail?.();
      // Only ssh2's own terminal auth failure is replaced by the earlier, specific cause.
      // A bare close (the socket dropped mid-auth, a server reset) is a network failure
      // even after a recoverable agent error: reporting that agent error made
      // classifySshFailure diagnose a network drop as an auth problem.
      const terminalIsAuth =
        typeof terminal === "object" &&
        terminal !== null &&
        (terminal as { level?: unknown }).level === "client-authentication";
      if (recovered !== undefined && terminalIsAuth) {
        reject(recovered);
        return;
      }
      reject(
        terminal ?? Object.assign(new Error(CLOSED_BEFORE_HANDSHAKE_MESSAGE), { level: "client-socket" as const }),
      );
    };
    client
      .on("ready", () => {
        if (settled) return;
        settled = true;
        resolve(client);
      })
      .on("error", (err) => {
        if (settled) return;
        if (isRecoverableAuthError(err)) {
          recovered ??= err;
          return;
        }
        fail(err);
      })
      .on("close", () => fail(undefined));
    // ssh2 validates the config inside connect() itself, so a bad one ("Cannot parse
    // privateKey") throws synchronously before any event can fire.
    try {
      start();
    } catch (err) {
      fail(err);
    }
  });
}

// Connects with the exact ConnectConfig as given — no hostVerifier is applied unless the
// caller supplied one. Use connect() for known_hosts-verified connections.
export function connectRaw(connectConfig: ConnectConfig): Promise<Client> {
  const client = new Client();
  return settleConnection(client, () => client.connect(connectConfig));
}

/** One hop of a ProxyJump chain, split into the fields `resolveConfig` accepts. */
export interface JumpHop {
  /** Hostname or ssh_config alias. IPv6 literals are UNBRACKETED, as `ssh -G` reports them. */
  host: string;
  /** Port from the spec; undefined leaves the choice to ssh_config / the default. */
  port?: number;
  /** Login from the spec; undefined leaves the choice to ssh_config / the environment. */
  username?: string;
}

function parsePort(text: string): number | undefined {
  if (!/^\d{1,5}$/.test(text)) return undefined;
  const port = Number.parseInt(text, 10);
  return port >= 1 && port <= 65535 ? port : undefined;
}

/**
 * Parse an OpenSSH ProxyJump value into its hops.
 *
 * `ssh -G <host>` prints the ProxyJump value VERBATIM -- it is the one field ssh
 * does not resolve for us -- so everything OpenSSH accepts in `ProxyJump` / `-J`
 * arrives here as one raw string and has to be split apart before any of it can be
 * handed to `resolveConfig`. Feeding the whole string back in as a `host` (what
 * this replaced) mangles every form but the bare hostname:
 *
 *   - "jeff@bastion.example.com:2222" resolved to hostname "bastion.example.com:2222"
 *     on port 22 -- DNS fails before a byte is sent.
 *   - "[2001:db8::1]:2222" resolved to host 2001:db8::1 on port 22 -- WORSE than
 *     failing: it connects, silently, to the wrong port.
 *   - a comma list ("first:2201,second:2202") was treated as a single hostname.
 *
 * It is also a host-key issue, not only a connectivity one: `knownHostsTargets`
 * rejects those mangled spellings and returns [], and a verifier with zero known
 * entries accepts ANY key unless SSH_MCP_STRICT_HOSTKEYS=1. Parsing correctly is
 * what puts the bastion hop back under real known_hosts checking.
 *
 * Grammar (OpenSSH ssh_config(5)): `[user@]host[:port]`, or the equivalent
 * `ssh://[user@]host[:port]` URI, with multiple hops separated by commas and
 * visited left to right. Rules that matter:
 *   - the login is split at the LAST "@" (an IPv6 literal has no "@", and a
 *     password-style "user@domain@host" spelling keeps the trailing host).
 *   - brackets come off FIRST, so only a ":port" that follows "]" is a port. A
 *     BARE IPv6 literal is all colons and no port -- never split it.
 *   - on an unbracketed host, a ":" suffix that is not a valid port number is left
 *     as part of the host, so a typo fails loudly instead of quietly dialing
 *     somewhere else. After a "]", anything but a valid ":port" keeps the whole text
 *     as the host the same way.
 */
export function parseJumpSpec(spec: string): JumpHop[] {
  const hops: JumpHop[] = [];
  for (const piece of spec.split(",")) {
    const hop = parseJumpHop(piece.trim());
    if (hop) hops.push(hop);
  }
  return hops;
}

function parseJumpHop(piece: string): JumpHop | null {
  if (!piece) return null;
  let rest = piece.startsWith("ssh://") ? piece.slice("ssh://".length) : piece;
  if (!rest) return null;

  let username: string | undefined;
  const at = rest.lastIndexOf("@");
  if (at !== -1) {
    username = rest.slice(0, at) || undefined;
    rest = rest.slice(at + 1);
  }

  let host = rest;
  let port: number | undefined;
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    // Unterminated bracket: leave the string alone rather than guess. It will fail
    // `isValidHostname` downstream, which is the correct outcome for a malformed spec.
    // Anything after the `]` other than a valid `:port` (`[::1]junk`, `[::1]:abc`,
    // `[::1]:0`, a bare `[::1]:`) leaves the WHOLE text as the host, which
    // isValidSshHost refuses -- dropping the suffix would quietly dial port 22, the same
    // reasoning as the unbracketed `host:notaport` case below.
    if (close !== -1) {
      const after = host.slice(close + 1);
      if (after === "") {
        host = host.slice(1, close);
      } else if (after.startsWith(":")) {
        const parsed = parsePort(after.slice(1));
        if (parsed !== undefined) {
          port = parsed;
          host = host.slice(1, close);
        }
      }
    }
  } else if (host.indexOf(":") !== -1 && host.indexOf(":") === host.lastIndexOf(":")) {
    // Exactly one colon -> host:port. Two or more means a bare IPv6 literal, which
    // carries no port (a port there requires brackets) and must never be split.
    const colon = host.lastIndexOf(":");
    const parsed = parsePort(host.slice(colon + 1));
    if (parsed !== undefined) {
      port = parsed;
      host = host.slice(0, colon);
    }
  }

  if (!host) return null;
  const hop: JumpHop = { host };
  if (port !== undefined) hop.port = port;
  if (username !== undefined) hop.username = username;
  return hop;
}

/**
 * Render a hop back into ProxyJump spelling. Round-trips through `parseJumpSpec`
 * (re-bracketing IPv6 so a port stays unambiguous), which is what lets a multi-hop
 * chain be handed to the recursion below as a plain `proxyJump` string, and what
 * makes the jump-host label in an error read the way the user wrote it.
 */
export function formatJumpHop(hop: JumpHop): string {
  const host = hop.host.includes(":") ? `[${hop.host}]` : hop.host;
  const withPort = hop.port ? `${host}:${hop.port}` : host;
  return hop.username ? `${hop.username}@${withPort}` : withPort;
}

/** Hard cap on ProxyJump nesting, a backstop behind the visited-set loop check. */
export const MAX_PROXY_JUMP_DEPTH = 8;

/**
 * Where `connectWithProxy` gets the client for the hop adjacent to the target, when it
 * should not dial a private one. ConnectionPool supplies this so hop connections are
 * pooled, shared and counted like any other entry. `acquire` receives the hop's
 * ResolvedConfig (its own upstream route already in `proxyJump`) and the jump chain so
 * far, for loop detection further up. `release` is called exactly once per successful
 * `acquire`, when the target no longer needs the hop: the target closed or errored, its
 * connect() threw, or the bastion refused the forwarded channel. The hop is never
 * end()ed here -- siblings may be riding on it.
 */
export interface JumpHopSource {
  acquire(resolved: ResolvedConfig, chain: ReadonlySet<string>): Promise<Client>;
  release(client: Client): void;
}

/**
 * A dial's identity on a jump chain: the resolved `user@host:port` plus the route it
 * is reached by (its ProxyJump, else its ProxyCommand). The recursion below is a pure
 * function of that route, so a repeat of this key on one chain is a loop that would
 * never end -- and nothing short of a repeat is. Keyed on `host:port` alone, one
 * private address reached twice through different bastions (overlapping RFC 1918
 * space: 10.0.0.5 behind gw-a, and a different 10.0.0.5 behind gw-b) was refused as a
 * loop that ssh itself connects through.
 *
 * Every field here is also in the pool key (pool.ts poolKey), so two dials the pool
 * would coalesce always share this key: the loop check fires before a hop acquire
 * could join an in-flight dial of its own ancestor and wait on itself.
 */
function jumpChainKey(resolved: ResolvedConfig): string {
  const cc = resolved.connectConfig;
  const route = resolved.proxyJump
    ? `j:${resolved.proxyJump}`
    : resolved.proxyCommand
      ? `c:${resolved.proxyCommand}`
      : "";
  return JSON.stringify([String(cc.username ?? ""), String(cc.host), cc.port ?? 22, route]);
}

/**
 * `visited` is internal recursion state: the jumpChainKey of every dial already on
 * this chain, target included. `ssh -G` catches a self-referential ProxyJump
 * ("jumphost loop via bastion") but not a cycle of two or more hosts (`Host a`
 * ProxyJump b / `Host b` ProxyJump a), which used to recurse until "Maximum call
 * stack size exceeded" -- synchronously, before the first await.
 *
 * `hopSource`: see JumpHopSource. Without one (connect(), a library caller) every hop
 * is a private connection owned by this target and ended with it, as before.
 */
export async function connectWithProxy(
  resolved: ResolvedConfig,
  visited: ReadonlySet<string> = new Set(),
  hopSource?: JumpHopSource,
): Promise<Client> {
  // This is the dial path -- the only place `connectConfig.algorithms` is ever read --
  // so start materializing the host-key preference order now. Deliberately not done in
  // resolveConfig: see the comment on the thunk there. STARTED here but awaited only right
  // before each dial below: nothing may be awaited before a ProxyJump hop's acquire (see
  // the note at that call), and the known_hosts lookups overlap the hop's dial this way.
  // The no-op catch only keeps a throw on the way there (a refused hop) from leaving the
  // promise unhandled; the awaits below still see a rejection.
  const algorithmsReady = resolved.applyHostKeyAlgorithms?.();
  algorithmsReady?.catch(() => {});
  // Describes THIS dial only; the pool can dial again on the same `resolved`.
  resolved.failedJumpHop = undefined;

  const hops = resolved.proxyJump ? parseJumpSpec(resolved.proxyJump) : [];
  if (hops.length === 0) {
    await algorithmsReady;
    return resolved.proxyCommand
      ? connectViaProxyCommand(resolved.connectConfig, resolved.proxyCommand)
      : connectRaw(resolved.connectConfig);
  }
  // resolveConfig would refuse a bad hop too, but as an "SSH host" the caller never
  // named. Check EVERY hop here, left to right, before anything is resolved or
  // dialed, so the refusal quotes the ProxyJump value as `ssh -G` reported it for
  // this target. Checking only the last hop pushed the others one recursion level
  // down, where the context was the re-bracketed spelling synthesized for that level
  // and the intermediate hop instead of the target.
  const hopContext = `in ProxyJump ${JSON.stringify(resolved.proxyJump)} for ${JSON.stringify(String(resolved.connectConfig.host))} (from ssh_config)`;
  const badHop = hops.find((hop) => !isValidSshHost(hop.host));
  if (badHop) {
    throw new InvalidHostError(badHop.host, {
      role: "ProxyJump hop",
      context: hopContext,
      refusedBefore: "any connection was made",
    });
  }
  // Same for a hop login starting with `-`: resolveConfig refuses it too, but as a bare
  // "SSH username" with nothing naming the ProxyJump it came from.
  const badHopUser = hops.find((hop) => hop.username?.startsWith("-"));
  if (badHopUser?.username !== undefined) {
    throw new InvalidHostError(badHopUser.username, {
      role: "ProxyJump hop username",
      context: hopContext,
      refusedBefore: "any connection was made",
      suggestion: "A username cannot start with a hyphen.",
    });
  }
  const chain = new Set(visited);
  chain.add(jumpChainKey(resolved));

  // OpenSSH visits a ProxyJump list left to right, so the LAST hop is the one
  // adjacent to the target -- it is the client that opens the forwarded channel
  // below. The hops before it are that hop's own proxy chain, which is exactly the
  // shape this function already implements one level down. An explicit multi-hop
  // spec wins over whatever ssh_config says about the last hop's own ProxyJump:
  // the user named the whole path.
  const jumpHop = hops[hops.length - 1];
  const jumpLabel = formatJumpHop(jumpHop);
  // Separate fields, not one re-joined string: resolveConfig honors an explicit
  // `port` / `username` over `ssh -G`, and that is the only mechanism by which a
  // spec-supplied port or login survives at all.
  // The explicit chain is this hop's route; its own ssh_config ProxyCommand is not (one
  // connection never uses both), so it is not even expanded -- expansion can refuse a
  // command (ProxyUseFdpass, %C, an unsafe %r) that would never run. A lone last hop
  // keeps its ProxyCommand: that is how OpenSSH's inner `ssh -W` would reach a bastion
  // configured with one.
  const jumpResolved = resolveConfig(
    { host: jumpHop.host, port: jumpHop.port, username: jumpHop.username },
    { ignoreProxyCommand: hops.length > 1 },
  );
  if (hops.length > 1) {
    jumpResolved.proxyJump = hops.slice(0, -1).map(formatJumpHop).join(",");
  }
  // Keyed only once the hop's route is final (the explicit chain above).
  if (chain.has(jumpChainKey(jumpResolved))) {
    throw new Error(`ProxyJump loop via ${jumpLabel}: it is already on this connection's jump chain`);
  }
  // `chain` holds the target PLUS every hop so far, so it is one larger than the hop
  // count: `>` lets exactly MAX_PROXY_JUMP_DEPTH hops through and refuses the next.
  if (chain.size > MAX_PROXY_JUMP_DEPTH) {
    throw new Error(`ProxyJump chain via ${jumpLabel} exceeds ${MAX_PROXY_JUMP_DEPTH} hops`);
  }
  let jumpClient: Client;
  try {
    // Pooled: the source dials (recursively, through this function with the same kind of
    // source) or reuses a shared hop. Nothing may be awaited between the loop checks above
    // and this call: a pool joins in-flight hop dials, and it is the synchronous descent
    // of each new dial through its whole chain -- with `chain` carried along -- that lets
    // the visited check above reject a route cycle before two dials could wait on each other.
    jumpClient = hopSource ? await hopSource.acquire(jumpResolved, chain) : await connectWithProxy(jumpResolved, chain); // recursive for chained proxies
  } catch (err: unknown) {
    // A host-key rejection on the BASTION lands in jumpResolved's own side channel,
    // which nobody upstream ever looks at: connect() and ConnectionPool.acquire hand
    // enhanceSshError the TARGET's resolved. Copy it across, labelled with the jump
    // host; without this a bastion whose known_hosts entry is stale (or missing the
    // offered algorithm) still surfaces as ssh2's bare "Host denied (verification
    // failed)" -- the exact opaque failure the rejection side channel exists to fix.
    // Nothing has dialed the target yet, so `current` here is null by construction.
    const jumpRejection = jumpResolved.hostKeyRejection?.current;
    if (jumpRejection && resolved.hostKeyRejection) {
      resolved.hostKeyRejection.current = {
        reason: jumpRejection.reason,
        message: `on jump host ${jumpLabel} -- ${jumpRejection.message}`,
      };
    }
    // Same blindness for every other failure on the way to the bastion: the caller's
    // diagnostics would otherwise describe the TARGET's user, host and credentials
    // (a `password` call shows no agent check) for a hop that offered the agent. A
    // deeper hop already recorded itself one level down; keep that one.
    resolved.failedJumpHop = jumpResolved.failedJumpHop ?? {
      host: jumpHop.host,
      label: jumpLabel,
      resolved: jumpResolved,
    };
    throw err;
  }

  // Create tunnel from jump host to target
  const targetHost = resolved.connectConfig.host as string;
  const targetPort = resolved.connectConfig.port as number;

  // Centralize jump-client teardown so the error and close paths can't double-throw on a
  // second end() call. ssh2's Client.end() is normally idempotent, but every other
  // end-call site in this module wraps in try/catch -- these two were the outliers.
  //
  // A pooled hop is shared, so this target lets go of its reference instead of ending
  // it, and exactly once: ssh2 emits close after error, and a second release would steal
  // a sibling target's reference. A private hop is ended exactly once too.
  let jumpReleased = false;
  const endJump = () => {
    if (jumpReleased) return;
    jumpReleased = true;
    if (hopSource) {
      hopSource.release(jumpClient);
      return;
    }
    try {
      jumpClient.end();
    } catch {
      // already ended
    }
  };

  // The target's host-key order (started at the top) must be in place before its
  // handshake, and the hop reference must not leak if computing it failed.
  try {
    await algorithmsReady;
  } catch (err) {
    endJump();
    throw err;
  }

  const stream = await new Promise<any>((resolve, reject) => {
    // A pooled hop can be one that died a moment ago, and ssh2 throws synchronously
    // ("Not connected") on a channel open over a closed transport -- which would skip
    // the callback and leak this target's hop reference.
    try {
      jumpClient.forwardOut("127.0.0.1", 0, targetHost, targetPort, (err, stream) => {
        if (err) {
          endJump();
          return reject(err);
        }
        resolve(stream);
      });
    } catch (err) {
      endJump();
      reject(err);
    }
  });

  // Connect through the tunnel. settleConnection decides when the dial is over (see it):
  // a recoverable agent error keeps the hop, a close before `ready` rejects. On failure
  // the forwarded channel is closed too -- a synchronous connect() throw ("Cannot parse
  // privateKey") fires no event, and without that the channel and the bastion connection
  // behind it stayed open.
  const client = new Client();
  let ready = false;
  client
    .on("ready", () => {
      ready = true;
    })
    // After ready, an error or close on the target lets go of the hop: the documented
    // "jump connections close with the target". Before ready, settleConnection's onFail does.
    .on("error", () => {
      if (ready) endJump();
    })
    .on("close", () => {
      endJump();
    });
  return settleConnection(
    client,
    () => client.connect({ ...resolved.connectConfig, sock: stream }),
    () => {
      try {
        stream.close?.();
      } catch {
        // channel already gone
      }
      endJump();
    },
  );
}

/**
 * The single shape for turning an SSH failure into the diagnosed error this server
 * advertises. Used by `connect()` and by `ConnectionPool.acquire()` for BOTH the
 * config-resolution and the connect step, so there is one implementation rather
 * than a copy per call site.
 *
 * Attaches, when available: the host-key rejection reason recorded by our
 * hostVerifier (ssh2 itself only ever says "Host denied (verification failed)"),
 * then the local SSH environment diagnostics that can explain THIS kind of failure
 * (classifySshFailure) -- a refused TCP connect does not get a warning about the
 * agent. Returns the original error untouched when there is nothing to add, so
 * `cause` chains stay short.
 */
export async function enhanceSshError(err: unknown, host: string, resolved?: ResolvedConfig): Promise<unknown> {
  // An input error, not an SSH failure: see InvalidHostError. Diagnostics here would
  // spawn `ssh -G` / `ssh-keygen` for the very value that was just refused, and bury
  // the one-line reason under warnings about this machine's agent and keys.
  if (isInvalidHostError(err)) return err;
  const extra: string[] = [];

  const rejection = resolved?.hostKeyRejection?.current;
  if (rejection) extra.push(`Host key check failed -- ${rejection.message}`);

  const diag = await formatDiagnostics(host, undefined, { kind: classifySshFailure(err, resolved), resolved });
  if (diag) extra.push(`SSH Diagnostics:\n${diag}`);

  if (extra.length === 0) return err;
  const message = err instanceof Error ? err.message : String(err);
  const enhanced = new Error([message, ...extra].join("\n\n"));
  enhanced.cause = err;
  return enhanced;
}

export async function connect(config: SSHConfig): Promise<Client> {
  // resolveConfig() must be INSIDE the wrapper: it does real I/O (readFileSync on
  // privateKeyPath, `ssh -G`), so a bad key path used to escape as a raw ENOENT
  // with none of the diagnostics this server promises.
  let resolved: ResolvedConfig | undefined;
  try {
    // The `ssh -G` lookups resolveConfig() and the dial make, run without blocking first.
    await warmSshConfig(config);
    resolved = resolveConfig(config);
    return await connectWithProxy(resolved);
  } catch (err: unknown) {
    throw await enhanceSshError(err, config.host, resolved);
  }
}

// ssh2's client.exec() runs the command through the remote user's login shell, so shell
// metacharacters (|, &&, >, globs, etc.) are interpreted. This is intentional — callers
// pass shell command strings. Higher-level helpers in ops.ts use shellQuote() when
// interpolating user-supplied values into command templates.
//
// stdout and stderr are each capped at maxBytes to prevent a chatty or misbehaving
// remote command from exhausting process memory. When the cap is hit, further data is
// dropped and a truncation marker is appended to the captured output.
export const DEFAULT_MAX_EXEC_BYTES = 10 * 1024 * 1024; // 10 MB per stream

// ---------------------------------------------------------------------------
// Pre-channel failures: the hook ConnectionPool.withConnection uses to retry a call
// that landed on a pooled connection which had silently died.
//
// A peer that vanished without a FIN/RST is only noticed by the keepalive (15s x 3),
// so for up to ~45s the pool hands out a dead client. The call is safe to repeat on a
// fresh connection ONLY when nothing reached the remote: the session channel never
// opened. Once it opens, the exec / subsystem request is on the wire and the command
// may have run, so a retry could run `rm` or a write twice.
//
// The tag is applied at the exact call sites that open a channel (exec() and
// getSftp()), never by message alone: ssh2 reuses "No response from server" for an
// SFTP channel lost MID-operation, which must not be retried.
// ---------------------------------------------------------------------------

// Symbol.for so the CLI and library bundles (separate module copies) agree on it.
const PRE_CHANNEL_CLIENT = Symbol.for("ssh-mcp.preChannelFailureClient");
// Channel-open attempts made by ONE withConnection call. withConnection retries only when
// the failing open was the FIRST channel op of the call: a callback that already ran
// `step-1` and then failed to open `step-2` must not re-run `step-1`. The count is per
// CALL, not per client, because concurrent calls share a pooled client: counted per client,
// every parallel holder's open bumped one shared number, so after an idle spell a burst of
// N parallel ssh_exec calls on a dead connection got one retry instead of N. Another
// holder's channel cannot have run anything for THIS call. An AsyncLocalStorage scope is
// what lets exec()/getSftp() find the call that invoked them without changing the signature
// of every tool callback (verified to propagate the same way on Node and on oam).
export interface ChannelOpenCounter {
  opens: number;
}
// Each scope links to the one it was opened inside, so a withConnection nested in another
// call's callback still counts toward the outer call: the inner work ran on the remote on
// behalf of the outer fn (possibly on the very same pooled client), and a retry of the outer
// fn would repeat it.
interface ChannelOpenScope {
  counter: ChannelOpenCounter;
  parent: ChannelOpenScope | undefined;
}
const channelOpenScope = new AsyncLocalStorage<ChannelOpenScope>();

/** Runs `fn` with `counter.opens` counting each exec/SFTP channel open `fn` attempts. */
export function countChannelOpens<T>(counter: ChannelOpenCounter, fn: () => Promise<T>): Promise<T> {
  return channelOpenScope.run({ counter, parent: channelOpenScope.getStore() }, fn);
}

// The ssh2 errors that mean "the channel was never opened". ssh2 1.17 (lib/client.js,
// lib/utils.js): "Not connected" is thrown by exec()/sftp() on an unwritable socket;
// "No response from server" is what a pending channel open gets when the socket closes;
// "(SSH) Channel open failure: ..." is the server's CHANNEL_OPEN_FAILURE (or a CLOSE in
// its place); "Channel is not open" is reqExec/reqSubsystem finding the channel already
// gone, before the request is written. Deliberately NOT here: "Unable to exec" -- that is
// also what an exec request gets when the connection drops AFTER it was sent, so the
// command may have run. ("Unable to start subsystem: sftp" IS safe for sftp, see getSftp.)
// Every string here is compared EXACTLY (bar the open-failure prefix) against what ssh2
// builds, and src/tests/pool-dead-retry.test.ts captures each one from a live ssh2
// client/server pair -- a hand-written test string once hid a constant ssh2 never produced. No
// socket error codes either: in ssh2 1.17 an ECONNRESET/EPIPE goes to the client's 'error'
// event, never to these callbacks, so a code arriving here would come from some future
// ssh2 code path whose timing relative to the exec request is unknown -- not provably safe.
const PRE_CHANNEL_MESSAGES = new Set(["Not connected", "No response from server", "Channel is not open"]);

function isPreChannelShape(err: unknown, extraMessage?: string): boolean {
  if (typeof err !== "object" || err === null) return false;
  const { message } = err as { message?: unknown };
  if (typeof message !== "string") return false;
  return (
    PRE_CHANNEL_MESSAGES.has(message) || message === extraMessage || message.startsWith("(SSH) Channel open failure")
  );
}

function noteChannelAttempt(): void {
  for (let scope = channelOpenScope.getStore(); scope; scope = scope.parent) scope.counter.opens++;
}

// Returns `err` itself (tagged when it is a pre-channel failure), so call sites stay
// one expression and the caller sees the original ssh2 error, stack and all.
function tagPreChannel(err: unknown, client: Client, extraMessage?: string): unknown {
  if (isPreChannelShape(err, extraMessage)) {
    try {
      Object.defineProperty(err, PRE_CHANNEL_CLIENT, { value: client, configurable: true });
    } catch {
      // A frozen error object: it simply is not retried.
    }
  }
  return err;
}

/**
 * The client a channel failed to open on, when `err` is such a failure from exec() or an
 * SFTP helper; otherwise undefined. A failure with this set never reached the remote.
 */
export function preChannelFailureClient(err: unknown): Client | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  return (err as { [PRE_CHANNEL_CLIENT]?: Client })[PRE_CHANNEL_CLIENT];
}

export function exec(
  client: Client,
  command: string,
  timeoutMs = 30000,
  maxBytes: number = DEFAULT_MAX_EXEC_BYTES,
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    let settled = false;
    // Tracked so the timeout handler can tear down the remote channel — without
    // this, a timed-out command keeps running on the server and leaks a channel.
    let activeStream: ClientChannel | null = null;
    // Set once the data listeners are wired. Detaches them and drops the captured
    // chunks so a timed-out command's output cannot keep growing (or keep the
    // already-captured megabytes alive) during the gap between our rejection and
    // the channel actually closing. Null until `client.exec` calls back.
    let releaseCapture: (() => void) | null = null;

    const settle = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    // signal() asks sshd to forward SIGTERM (often disabled server-side);
    // close() tears the channel down regardless. Try both, ignore failures —
    // the only goal is "stop the remote work, don't leak the channel".
    const teardownStream = (stream: ClientChannel) => {
      try {
        stream.signal("TERM");
      } catch {
        /* ignore */
      }
      try {
        stream.close();
      } catch {
        /* ignore */
      }
    };

    const timer = setTimeout(() => {
      // Release first: the stream can keep emitting data between signal/close and
      // the channel actually going away, and nothing will ever read those bytes.
      // The "error" listeners stay attached on purpose -- an EventEmitter with no
      // "error" listener throws, and settle() already makes their reject a no-op.
      releaseCapture?.();
      if (activeStream) teardownStream(activeStream);
      settle(() => reject(new Error(`Command timed out after ${timeoutMs}ms`)));
    }, timeoutMs);

    // ssh2's Client.exec THROWS synchronously ("Not connected") on a client whose
    // socket died while the caller held it. Without this catch the promise still
    // rejected (the executor throwing), but the timer above was never cleared and
    // held the event loop for the full timeoutMs.
    noteChannelAttempt();
    try {
      client.exec(command, onExec);
    } catch (err: unknown) {
      settle(() => reject(tagPreChannel(err, client)));
    }

    function onExec(err: Error | undefined, stream: ClientChannel): void {
      if (err) {
        // A timeout that already settled wins; the tag only matters on the rejection
        // that actually reaches the caller.
        settle(() => reject(tagPreChannel(err, client)));
        return;
      }
      activeStream = stream;

      const out = cappedCapture(maxBytes);
      const errOut = cappedCapture(maxBytes);
      const appendStdout = out.append;
      const appendStderr = errOut.append;

      stream
        .on("close", (code: number | null, signal?: string) => {
          const stdoutTruncated = out.truncated();
          const stderrTruncated = errOut.truncated();
          let stdout = out.text();
          let stderr = errOut.text();
          if (stdoutTruncated) stdout += `\n[output truncated at ${maxBytes} bytes]`;
          if (stderrTruncated) stderr += `\n[stderr truncated at ${maxBytes} bytes]`;
          // ssh2 emits close(code, signal). When the remote channel closes signal-only
          // (server-side kill), code is null/undefined. -1 is a clearer "no exit code"
          // sentinel than the previous 0, which conflated "signaled" with "success."
          // The signal name (if present) is also surfaced so callers can distinguish.
          const exitCode = typeof code === "number" ? code : -1;
          const result: ExecResult = { stdout, stderr, code: exitCode };
          if (stdoutTruncated) result.stdoutTruncated = true;
          if (stderrTruncated) result.stderrTruncated = true;
          if (signal) result.signal = signal;
          settle(() => resolve(result));
        })
        .on("data", appendStdout)
        .on("error", (err: Error) => {
          settle(() => reject(err));
        });

      stream.stderr.on("data", appendStderr).on("error", (err: Error) => {
        settle(() => reject(err));
      });

      releaseCapture = () => {
        stream.removeListener("data", appendStdout);
        stream.stderr.removeListener("data", appendStderr);
        out.clear();
        errOut.clear();
      };

      // The timer can fire BEFORE client.exec() calls back, in which case
      // activeStream was still null and the handler above had nothing to release or
      // tear down. Do both now. (The only settle that can precede this callback is
      // the timeout: the exec-error path returns before we get here.)
      if (settled) {
        releaseCapture();
        teardownStream(stream);
      }
    }
  });
}

/**
 * One output stream's capture, capped at `maxBytes`: data past the cap is dropped
 * and `truncated()` turns true. stdout and stderr each get their own.
 */
function cappedCapture(maxBytes: number) {
  const chunks: Buffer[] = [];
  let bytes = 0;
  let truncated = false;
  return {
    append(data: Buffer): void {
      if (truncated) return;
      const remaining = maxBytes - bytes;
      if (data.length <= remaining) {
        chunks.push(data);
        bytes += data.length;
        return;
      }
      if (remaining > 0) {
        chunks.push(data.subarray(0, remaining));
        bytes += remaining;
      }
      truncated = true;
    },
    text: (): string => Buffer.concat(chunks).toString("utf8"),
    truncated: (): boolean => truncated,
    clear(): void {
      chunks.length = 0;
      bytes = 0;
    },
  };
}

function getSftp(client: Client): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    noteChannelAttempt();
    // Retry-safe HERE, unlike exec's "Unable to exec". ssh2 1.17's reqSubsystem builds
    // `Unable to start subsystem: ${name}` (lib/client.js) when the subsystem request gets
    // CHANNEL_FAILURE, or when the channel closes with that request still pending. Both
    // reach Client.sftp's reqSubsystemCb BEFORE it attaches the SFTP instance or calls
    // sftp._init(), so not even the SFTP INIT packet -- let alone a file op -- was sent.
    // The suffix is the subsystem name ssh2 itself passes ('sftp'), so match it exactly.
    const SUBSYSTEM_REFUSED = "Unable to start subsystem: sftp";
    // client.sftp() throws "Not connected" synchronously on a dead socket; caught here
    // (rather than left to the executor) so it is tagged like the async failures.
    try {
      client.sftp((err, sftp) => {
        if (err) return reject(tagPreChannel(err, client, SUBSYSTEM_REFUSED));
        resolve(sftp);
      });
    } catch (err: unknown) {
      reject(tagPreChannel(err, client, SUBSYSTEM_REFUSED));
    }
  });
}

/**
 * Per-call deadline for the SFTP helpers. The connection has keepalives and nothing
 * else: ssh2's readyTimeout bounds only the handshake, so a sftp subsystem that
 * stalls while sshd keeps answering keepalives (a hung NFS mount, a FIFO) used to
 * hold the call -- and its pool slot -- forever. Generous on purpose: this exists to
 * end a hang, not to race a slow-but-working server.
 */
export const DEFAULT_SFTP_TIMEOUT_MS = 120_000;
/**
 * The INACTIVITY timeout for whole-file transfers (fastPut / fastGet). Unlike the
 * per-call deadline above it is reset by every chunk the transfer moves, so a
 * healthy multi-gigabyte transfer may run as long as it needs; only a transfer that
 * makes no progress for this long is aborted.
 */
export const DEFAULT_SFTP_TRANSFER_TIMEOUT_MS = 600_000;

/**
 * Open an SFTP session, run `fn` on it, and always end the session -- on success,
 * on failure, and on timeout. When `timeoutMs` elapses first the session is ended
 * (which aborts whatever is in flight on it) and the call rejects; a late result
 * from `fn` is ignored.
 *
 * With `idle` set, `timeoutMs` is an inactivity timeout instead of a whole-call
 * deadline: each call of the `progress` callback handed to `fn` restarts it.
 * Without it `progress` is a no-op, so the deadline stays absolute.
 */
function withSftp<T>(
  client: Client,
  what: string,
  timeoutMs: number,
  fn: (sftp: SFTPWrapper, progress: () => void) => Promise<T>,
  idle = false,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let sftp: SFTPWrapper | null = null;
    let ended = false;
    const end = () => {
      if (!sftp || ended) return;
      ended = true;
      try {
        sftp.end();
      } catch {
        // already closed
      }
    };
    const finish = (complete: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      end();
      complete();
    };
    const onTimeout = () =>
      finish(() =>
        reject(new Error(`SFTP ${what} timed out after ${timeoutMs}ms${idle ? " with no transfer progress" : ""}`)),
      );
    let timer = setTimeout(onTimeout, timeoutMs);
    const progress = () => {
      if (!idle || settled) return;
      clearTimeout(timer);
      timer = setTimeout(onTimeout, timeoutMs);
    };
    getSftp(client).then(
      (s) => {
        sftp = s;
        // The deadline passed while the subsystem was still opening: close it now.
        if (settled) return end();
        fn(s, progress).then(
          (value) => finish(() => resolve(value)),
          (err: unknown) => finish(() => reject(err)),
        );
      },
      (err: unknown) => finish(() => reject(err)),
    );
  });
}

function sftpStat(sftp: SFTPWrapper, remotePath: string): Promise<Stats> {
  return new Promise((resolve, reject) => {
    sftp.stat(remotePath, (err, st) => (err ? reject(err) : resolve(st)));
  });
}

function sftpOpenRead(sftp: SFTPWrapper, remotePath: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    sftp.open(remotePath, "r", (err, h) => (err ? reject(err) : resolve(h)));
  });
}

/** One SFTP READ. Resolves 0 at end of file. */
function sftpRead(
  sftp: SFTPWrapper,
  handle: Buffer,
  buf: Buffer,
  off: number,
  len: number,
  pos: number,
): Promise<number> {
  return new Promise((resolve, reject) => {
    sftp.read(handle, buf, off, len, pos, (err, bytesRead) => {
      if (err) return reject(err);
      // ssh2 swallows an SFTP EOF status on read and calls back with no count.
      resolve(bytesRead ?? 0);
    });
  });
}

export const DEFAULT_MAX_READ_BYTES = 10 * 1024 * 1024; // 10 MB
const READ_CHUNK_BYTES = 256 * 1024;

/**
 * A byte count in the largest unit (MB, KB, bytes) that leaves it at least 1, to one
 * decimal with a trailing ".0" dropped: "10 MB", "3.5 MB", "9.8 KB", "1000 bytes", "1 byte". A cap
 * below 1 MB used to print as "the 0 MB limit".
 */
function formatSize(bytes: number): string {
  const rounded = (unit: number) => Number((bytes / unit).toFixed(1));
  // Pick the unit AFTER rounding: 1048566 bytes is 1023.99 KB, which would print "1024 KB".
  if (bytes >= 1024 * 1024 || rounded(1024) >= 1024) return `${rounded(1024 * 1024)} MB`;
  if (bytes >= 1024) return `${rounded(1024)} KB`;
  return bytes === 1 ? "1 byte" : `${bytes} bytes`;
}

export async function readFile(
  client: Client,
  remotePath: string,
  maxBytes = DEFAULT_MAX_READ_BYTES,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<string> {
  return withSftp(client, `read of ${remotePath}`, timeoutMs, async (sftp) => {
    const stats = await sftpStat(sftp, remotePath);
    // Cheap early refusal for a file that SAYS it is too big -- no bytes move.
    if (stats.size > maxBytes) {
      throw new Error(
        `File is ${formatSize(stats.size)}, exceeds ${formatSize(maxBytes)} limit. Read it a page at a time with ssh_read_file's offset and length arguments (byte offsets; the file is ${stats.size} bytes).`,
      );
    }
    // ...but stat.size is not a bound. /dev/zero, /dev/urandom, a FIFO or a /proc
    // file report size 0, and ssh2's own readFile reads a size-0 file until EOF with
    // no limit, growing this process's memory without end. So read through our own
    // loop and stop one byte past the cap: reaching it proves the file is too big.
    const handle = await sftpOpenRead(sftp, remotePath);
    try {
      const chunks: Buffer[] = [];
      let got = 0;
      while (got <= maxBytes) {
        const buf = Buffer.alloc(Math.min(READ_CHUNK_BYTES, maxBytes + 1 - got));
        const n = await sftpRead(sftp, handle, buf, 0, buf.length, got);
        if (n === 0) break;
        chunks.push(n === buf.length ? buf : buf.subarray(0, n));
        got += n;
      }
      if (got > maxBytes) {
        throw new Error(
          `File exceeds the ${formatSize(maxBytes)} limit: more than ${maxBytes} bytes were read although it reported a size of ${stats.size} bytes (a special file such as a device or FIFO, or one still growing). Read it a page at a time with ssh_read_file's offset and length arguments.`,
        );
      }
      return Buffer.concat(chunks, got).toString("utf8");
    } finally {
      sftp.close(handle, () => {});
    }
  });
}

/** One page of a remote file, plus where it sits in the whole. */
export interface FileRange {
  /** The bytes read, decoded as UTF-8. A page boundary can split a multi-byte character. */
  text: string;
  /** Byte offset the page starts at (as requested). */
  offset: number;
  /** Number of bytes actually read: less than requested at end of file. */
  bytesRead: number;
  /**
   * Size of the whole file, from the same stat. ABSENT when the stat reported 0:
   * for a /proc file, a device or a FIFO that means "unknown", not "empty", so the
   * page may hold data and more may follow. (A genuinely empty file lands here too
   * and simply reads 0 bytes.)
   */
  size?: number;
}

/**
 * Read `length` bytes of a remote file starting at byte `offset`.
 *
 * The paging half of ssh_read_file. A whole-file read is capped at 10 MB here, but a
 * proxy in front of this server can cap far lower -- Yaw MCP keeps 100 KB of a result
 * by default and cuts the rest -- so a large file has to be readable in pages without
 * turning a cap off. `length` is bounded by the same `maxBytes` as a whole read.
 */
export async function readFileRange(
  client: Client,
  remotePath: string,
  offset: number,
  length: number,
  maxBytes = DEFAULT_MAX_READ_BYTES,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<FileRange> {
  if (!Number.isSafeInteger(offset) || offset < 0)
    throw new Error(`offset must be a non-negative integer, got ${offset}`);
  if (!Number.isSafeInteger(length) || length <= 0) throw new Error(`length must be a positive integer, got ${length}`);
  if (length > maxBytes) {
    throw new Error(
      `length ${length} exceeds the ${formatSize(maxBytes)} limit for one read. Use a smaller length and page with offset.`,
    );
  }
  return withSftp(client, `read of ${remotePath}`, timeoutMs, async (sftp) => {
    const stats = await sftpStat(sftp, remotePath);
    // A size of 0 is not "empty" for a /proc file or a device -- it is "unknown" --
    // so do not clamp the page to it; the read loop below stops at EOF either way.
    const sizeKnown = stats.size !== 0;
    const sized = <T extends object>(page: T): T & { size?: number } =>
      sizeKnown ? { ...page, size: stats.size } : page;
    const want = sizeKnown ? Math.max(0, Math.min(length, stats.size - offset)) : length;
    if (want === 0) return sized({ text: "", offset, bytesRead: 0 });
    const handle = await sftpOpenRead(sftp, remotePath);
    try {
      const buf = Buffer.alloc(want);
      let got = 0;
      // A single SFTP READ may return fewer bytes than asked (servers cap a packet,
      // commonly at 32-256 KB), so loop until the page is full or the file ends.
      while (got < want) {
        const n = await sftpRead(sftp, handle, buf, got, want - got, offset + got);
        if (n === 0) break;
        got += n;
      }
      return sized({ text: buf.subarray(0, got).toString("utf8"), offset, bytesRead: got });
    } finally {
      sftp.close(handle, () => {});
    }
  });
}

export async function writeFile(
  client: Client,
  remotePath: string,
  content: string,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<void> {
  return withSftp(
    client,
    `write of ${remotePath}`,
    timeoutMs,
    (sftp) =>
      new Promise<void>((resolve, reject) => {
        sftp.writeFile(remotePath, content, (err) => (err ? reject(err) : resolve()));
      }),
  );
}

export async function uploadFile(
  client: Client,
  localPath: string,
  remotePath: string,
  timeoutMs = DEFAULT_SFTP_TRANSFER_TIMEOUT_MS,
): Promise<void> {
  const resolvedLocal = expandTilde(localPath);
  return withSftp(
    client,
    `upload to ${remotePath}`,
    timeoutMs,
    (sftp, progress) =>
      new Promise<void>((resolve, reject) => {
        sftp.fastPut(resolvedLocal, remotePath, { step: progress }, (err) => (err ? reject(err) : resolve()));
      }),
    true, // an inactivity timeout: a long transfer that keeps moving bytes is not aborted
  );
}

export async function downloadFile(
  client: Client,
  remotePath: string,
  localPath: string,
  timeoutMs = DEFAULT_SFTP_TRANSFER_TIMEOUT_MS,
): Promise<void> {
  const resolvedLocal = expandTilde(localPath);
  return withSftp(
    client,
    `download of ${remotePath}`,
    timeoutMs,
    (sftp, progress) =>
      new Promise<void>((resolve, reject) => {
        sftp.fastGet(remotePath, resolvedLocal, { step: progress }, (err) => (err ? reject(err) : resolve()));
      }),
    true, // an inactivity timeout, as for uploadFile
  );
}

export async function listDir(
  client: Client,
  remotePath: string,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<string[]> {
  return withSftp(
    client,
    `listing of ${remotePath}`,
    timeoutMs,
    (sftp) =>
      new Promise<string[]>((resolve, reject) => {
        sftp.readdir(remotePath, (err, list) => (err ? reject(err) : resolve(list.map((item) => item.filename))));
      }),
  );
}

export interface FileStats {
  size: number;
  /** POSIX mode as a decimal number. Use modeOctal for the human-readable form. */
  mode: number;
  /** POSIX mode formatted as a 4-digit octal string (e.g. "0755"). */
  modeOctal: string;
  uid: number;
  gid: number;
  /** Unix timestamp (seconds since epoch) of last modification. */
  mtime: number;
  /** Unix timestamp (seconds since epoch) of last access. */
  atime: number;
  isFile: boolean;
  isDirectory: boolean;
  isSymbolicLink: boolean;
  /**
   * Set only when isSymbolicLink is true. `false` means the link's target could not be
   * resolved (dangling, or a loop): the metadata above is then the LINK's own, and
   * isFile/isDirectory are both false. Absent for a non-symlink.
   */
  targetResolved?: boolean;
}

// SFTP status code (draft-ietf-secsh-filexfer-02), as ssh2 sets it on `err.code`.
// OpenSSH's sftp-server (errno_to_portable) maps ENOENT, ENOTDIR, EBADF and ELOOP
// ALL to NO_SUCH_FILE, so a dangling link and a looping one both arrive as this
// code. FAILURE (4) is the catch-all for every errno it has no code for (EIO,
// ESTALE, ...): an unknown error, never evidence that the target is missing.
const SFTP_NO_SUCH_FILE = 2;

/**
 * Two calls, deliberately, because one cannot answer both questions.
 *
 * TYPE comes from `lstat`, which reports on the path itself. SFTP `stat` FOLLOWS
 * symlinks, so it can never report `isSymbolicLink: true` -- the flag this function
 * has always returned, and which `ssh_stat` advertises, was dead: a symlink to a
 * directory arrived as `isDirectory` and a dangling one rejected ENOENT before
 * anything was formatted. `deleteFile` below already uses `lstat` for exactly this
 * distinction.
 *
 * SIZE and the rest come from `stat`, the TARGET's metadata, because "how big is
 * this" means the target -- a symlink's own size is the length of its path string,
 * which is never the answer anyone wants. When the target cannot be resolved (a
 * dangling link, or a loop) we fall back to the link's own stats, mark the result
 * `targetResolved: false` so the caller knows the metadata is the link's, and still
 * report it rather than failing the call the way `stat` alone did. Only those two
 * outcomes fall back, and both arrive as the NO_SUCH_FILE status: every other error on
 * the target is rethrown -- another SFTP status (PERMISSION_DENIED above all) and any
 * status-less error (ssh2's "No response from server" when the channel is lost, or
 * anything else that carries no status) -- because "the target is unreadable" (or
 * "never checked") is not "the target is missing" and used to render identically.
 *
 * For a non-symlink the two calls agree by definition, so nothing changes there.
 */
export function statFile(client: Client, remotePath: string, timeoutMs = DEFAULT_SFTP_TIMEOUT_MS): Promise<FileStats> {
  return withSftp(client, `stat of ${remotePath}`, timeoutMs, (sftp) => statOn(sftp, remotePath));
}

async function statOn(sftp: SFTPWrapper, remotePath: string): Promise<FileStats> {
  const call = (fn: "lstat" | "stat") =>
    new Promise<Stats>((resolve, reject) => {
      sftp[fn](remotePath, (err, stats) => (err ? reject(err) : resolve(stats)));
    });
  // lstat first: it succeeds for anything that exists, link or not. If this fails
  // the path is genuinely absent, which is the same rejection as before.
  const link = await call("lstat");
  const isSymbolicLink = link.isSymbolicLink();
  // Only pay the second round-trip when it can differ.
  let meta = link;
  let targetResolved: boolean | undefined;
  if (isSymbolicLink) {
    try {
      meta = await call("stat");
      targetResolved = true;
    } catch (err) {
      // Dangling or looping symlink (both NO_SUCH_FILE from OpenSSH) -- keep the link's
      // own stats and report it as an unresolved symlink rather than rejecting. Anything
      // else propagates: another SFTP status (PERMISSION_DENIED, the FAILURE catch-all for
      // an I/O error), and every status-less error -- a lost connection, where ssh2 fails
      // each pending request with a bare "No response from server", never checked the
      // target, and rendering it as "dangling" would report a missing target.
      if ((err as { code?: unknown }).code !== SFTP_NO_SUCH_FILE) throw err;
      targetResolved = false;
    }
  }
  // ssh2 exposes the type checks as methods, not boolean fields -- materialize them
  // up front so the result is a plain JSON-safe object the MCP layer can serialize.
  return {
    size: meta.size,
    mode: meta.mode,
    modeOctal: (meta.mode & 0o7777).toString(8).padStart(4, "0"),
    uid: meta.uid,
    gid: meta.gid,
    mtime: meta.mtime,
    atime: meta.atime,
    // isFile / isDirectory describe the TARGET (they pair with the metadata above);
    // isSymbolicLink describes the PATH. A symlink to a directory is therefore both
    // a directory and a symlink, and the caller decides which matters.
    isFile: meta.isFile(),
    isDirectory: meta.isDirectory(),
    isSymbolicLink,
    // Only on a symlink, so a plain path's result shape is unchanged.
    ...(targetResolved === undefined ? {} : { targetResolved }),
  };
}

// Single-shot path removal. Stats first to dispatch to unlink (files / symlinks) vs rmdir
// (empty dirs) -- both give better error messages than blind try-unlink-fallback-rmdir,
// and a directory delete on a non-empty dir fails clearly with ENOTEMPTY rather than the
// generic "Failure" that SFTP returns when unlink hits a directory.
//
// The dispatch uses lstat, NOT stat, so it describes the path itself instead of whatever
// it points at. With stat (which follows symlinks) a symlink to a directory reported
// isDirectory() and got sent to rmdir(<symlink path>) -- which fails, since the link is
// not a directory -- and a DANGLING symlink could not be deleted at all, because stat
// rejected with ENOENT on the missing target before we ever reached unlink. lstat makes
// both cases what the comment always claimed: a symlink is unlinked, target irrelevant.
//
// Recursive delete is intentionally NOT supported here. Agents that want it should call
// `ssh_exec rm -rf <path>` explicitly so the destructive intent is visible in the tool
// trace, not hidden behind a flag on a "delete" tool.
export async function deleteFile(
  client: Client,
  remotePath: string,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<void> {
  return withSftp(client, `delete of ${remotePath}`, timeoutMs, async (sftp) => {
    const stats = await new Promise<{ isDirectory: () => boolean }>((resolve, reject) => {
      sftp.lstat(remotePath, (err, stats) => {
        if (err) return reject(err);
        resolve(stats);
      });
    });
    await new Promise<void>((resolve, reject) => {
      const done = (err: Error | null | undefined) => (err ? reject(err) : resolve());
      if (stats.isDirectory()) {
        sftp.rmdir(remotePath, done);
      } else {
        sftp.unlink(remotePath, done);
      }
    });
  });
}

// Create a directory via SFTP. With recursive=true, walks the path and creates each
// missing segment in order -- SFTP has no native `mkdir -p` equivalent -- with
// `mkdir -p` semantics: a segment that already exists AS A DIRECTORY (the leaf
// included) is fine, so the call is idempotent. Any other failure is surfaced with
// its own error. Non-recursive mode is plain `mkdir`: an existing path errors.
//
// A leading `~` is refused, not walked: SFTP has no shell to expand it, so "~/a" used to
// be treated as a relative path and create a literal "./~" directory in the SFTP working
// directory. The other SFTP tools refuse ~ in their schema (AbsoluteRemotePathSchema,
// tools.ts); this check is the library-level twin of ssh_mkdir's schema, which shares
// SFTP_TILDE_MESSAGE. A directory really named `~x` is still reachable as "./~x".
export const SFTP_TILDE_MESSAGE =
  "~ is not expanded over SFTP (there is no shell). Pass an absolute path, or a path relative to the SFTP working directory (normally the remote user's home): use a/b for ~/a/b, and ./~x for a directory literally named ~x.";

export async function makeDir(
  client: Client,
  remotePath: string,
  recursive = false,
  timeoutMs = DEFAULT_SFTP_TIMEOUT_MS,
): Promise<void> {
  if (remotePath.startsWith("~")) throw new Error(SFTP_TILDE_MESSAGE);
  return withSftp(client, `mkdir of ${remotePath}`, timeoutMs, (sftp) => makeDirOn(sftp, remotePath, recursive));
}

async function makeDirOn(sftp: SFTPWrapper, remotePath: string, recursive: boolean): Promise<void> {
  const mkOne = (path: string) =>
    new Promise<void>((resolve, reject) => {
      sftp.mkdir(path, (err) => (err ? reject(err) : resolve()));
    });
  // `stat`, not `lstat`: like `mkdir -p`, a symlink to a directory (e.g. a /home
  // that links to /usr/home) counts as an existing directory to walk through.
  const isDirectory = (path: string) =>
    new Promise<boolean>((resolve) => {
      sftp.stat(path, (err, st) => resolve(!err && st.isDirectory()));
    });

  if (!recursive) {
    await mkOne(remotePath);
    return;
  }

  // Normalize and walk segments. POSIX absolute paths start with /; a relative path
  // resolves against the SFTP working directory. A leading ~ never gets here -- makeDir
  // refuses it, since SFTP has no shell to expand it.
  //
  // The seed carries the absolute/relative distinction on its own: "" grows to "/a",
  // "/a/b"; "." grows to "./a", "./a/b". The per-iteration append is therefore the same
  // expression either way (it used to be a ternary with two byte-identical branches).
  const parts = remotePath.split("/").filter(Boolean);
  let cur = remotePath.startsWith("/") ? "" : ".";
  for (const part of parts) {
    cur = `${cur}/${part}`;
    try {
      await mkOne(cur);
    } catch (e: unknown) {
      // SFTP answers an existing directory with the same generic "Failure" it uses
      // for much else, so the error alone cannot tell "already there" from a real
      // problem. Ask: a directory already at this path is exactly what we wanted.
      // Anything else -- a FILE in the way, or a permission denial on a segment
      // that does not exist -- rethrows THIS segment's error, rather than being
      // swallowed and resurfacing as a misleading "No such file" on the leaf.
      if (!(await isDirectory(cur))) throw e;
    }
  }
}
