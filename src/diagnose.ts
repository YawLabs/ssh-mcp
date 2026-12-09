import { execFile, execFileSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  constants as fsConstants,
  fstatSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { isIP } from "node:net";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, posix, win32 } from "node:path";
import { domainToASCII } from "node:url";
import { parseSshConfigOutput } from "./ssh-config.js";

export interface DiagnosticResult {
  status: "ok" | "warning" | "error";
  message: string;
}

export interface DiagnosticReport {
  overall: "ok" | "warning" | "error";
  checks: Array<{ name: string } & DiagnosticResult>;
  suggestions: string[];
  /** The host:port the known_hosts checks used. Absent when input validation failed. */
  target?: ScanTarget;
}

// NOTE on duplicate config parsing: `checkSshConfig` below parses `~/.ssh/config`
// directly (regex) for the read-only diagnostic, while `resolveConfig` in ssh.ts
// delegates to `ssh -G` to get the resolved effective settings. The two paths
// answer different questions (raw text dump vs. resolved values with Match/
// Include/host-pattern expansion), so unifying them is deferred. If a new SSH
// config directive is added, both parsers need updating independently.
//
// checkSshConfig's parse is APPROXIMATE. `ssh -G` (via configLookup below /
// resolveConfig in ssh.ts) is the authority on what SSH will actually do; the
// diagnostic exists only to show the operator the relevant slice of their config
// file. What it DOES handle: global directives before the first Host/Match line
// (they apply to every host, and are shown under a `# global` label); `Host
// <patterns>` and the `Host=<patterns>` separator form; WHITESPACE-separated
// pattern lists; `*` and `?` wildcards, matched by a linear-time glob walk (no
// regex, so no backtracking blow-up), with every other character literal;
// CASE-SENSITIVE matching against the host as typed, as ssh does (measured: `Host
// Prod` selects `Prod`, not `prod`); `!` negation (a matching negated pattern
// disqualifies the whole line, per ssh_config(5) PATTERNS); and `#` comments,
// stripped to end-of-line before any parsing, so neither a word in a trailing
// comment nor a commented-out directive is read as config.
//
// Note what is deliberately NOT handled: commas are NOT pattern separators on a
// `Host` line. `Host` takes whitespace-separated patterns, each matched whole;
// comma-separated pattern LISTS are a `Match` criteria construct. Probed on
// OpenSSH_10.2p1 -- with `Host web1,web2` + `User deploy`, both `ssh -G web1`
// and `ssh -G web2` report the DEFAULT user, i.e. the block applies to neither.
// Splitting on commas here would report the block for both, which is the one
// failure mode this diagnostic must not have. Treating the token as a single
// literal pattern reproduces ssh exactly.
//
// Known limitations. All but the last make the report INCOMPLETE (a directive
// that applies is not shown) rather than wrong-way-round (a directive that does
// not apply is shown as if it did):
//   - `Include` directives are not followed. Directives living in an included
//     file are invisible to the diagnostic.
//   - `Match` blocks are not evaluated. A `Match` line ENDS the current Host
//     block and nothing inside it is reported, even when its criteria hold.
//   - Quoted patterns (`Host "my server"`) are not unquoted and will not match.
//   - A `#` inside a quoted value (e.g. a ProxyCommand argument) is treated as a
//     comment start and truncates the line early, where ssh would keep it.
//   - Percent tokens (%h, %p) and CanonicalizeHostname rewriting are not applied.
//   - The one over-reporting case: directives are echoed verbatim, with no
//     keyword/value splitting, no first-value-wins precedence, and no built-in
//     defaults. The global section and every `Host` line that selects the host
//     contribute their bodies, so
//     two conflicting `User` lines are both printed even though ssh honours only
//     the first. The report is a superset of the effective config here; it never
//     invents a directive the operator did not write, but the operator must
//     apply first-value-wins themselves (or read `ssh -G`) to know which one won.
//
// Files in ~/.ssh that are never private keys. Shared by `checkSshKeys` below and
// `listSshKeys` in env.ts -- they scan the same directory for the same thing, and
// previously kept two hand-maintained copies of this list that had already drifted
// ("environment" was in one and not the other).
export const SSH_NON_KEY_FILES: ReadonlySet<string> = new Set([
  "known_hosts",
  "known_hosts.old",
  "config",
  "authorized_keys",
  "environment",
]);

// Validate a hostname before it reaches ssh / ssh-keygen / ssh-keyscan. No shell is
// involved anywhere (every call is execFile / execFileSync with an argv), so the concern is
// OPTION injection -- a host read as a flag -- plus keeping odd bytes out of argv.
// Accepted: letters, digits, dots, underscores and hyphens (not leading), or a
// bracketed IPv6 literal. A port is never part of the host.
export const INVALID_HOSTNAME_SUGGESTION =
  "Provide a valid hostname: letters, digits, dots, underscores and hyphens (not leading), or a bracketed IPv6 literal like [::1]. Pass the port separately, not as host:port.";

export function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  // IPv6 in brackets: [::1], [2001:db8::1]
  if (host.startsWith("[")) {
    return /^\[[0-9a-fA-F:]+\]$/.test(host);
  }
  // Reject a leading '-' so a host like "-oProxyCommand=evil" or "-E" can't be
  // smuggled in as a flag where it reaches ssh / ssh-keygen positionally (those
  // calls can't all be guarded with `--` -- e.g. `ssh-keygen -F <host>` takes the
  // host as the value of -F). Internal hyphens (my-server) stay valid.
  if (host.startsWith("-")) return false;
  // Standard hostname, IPv4, or SSH config alias (alphanumeric, dots, hyphens, underscores).
  // Underscore is allowed even though DNS labels technically forbid it, because SSH config
  // aliases commonly use it (e.g. "my_server") and rejecting them would surprise users.
  return /^[a-zA-Z0-9._-]+$/.test(host);
}

// The connection path's host check (resolveConfig in ssh.ts, so ssh_exec, the SFTP
// tools, ssh_multi_exec, every pool acquire, and each ProxyJump hop). It is
// isValidHostname plus three more shapes the connection path dialed long before this
// check existed, and must keep dialing:
//
//   - a BARE IPv6 literal such as `::1`, `fe80::1` or `fe80::1%eth0`. ssh2 dials those
//     as-is, `ssh -G '[::1]'` prints the bare form, and a ProxyJump hop arrives bare
//     after parseJumpSpec strips its brackets.
//   - a BRACKETED IPv6 literal with a zone id, `[fe80::1%eth0]` (isValidHostname's
//     bracket form is hex and colons only). resolveConfig dials it unbracketed.
//   - an internationalized hostname, `bücher.de` (isInternationalHostname below).
//
// `net.isIP` decides the IPv6 shapes, and an IPv6 literal can never start with '-',
// so nothing option-shaped gets through. The diagnostic and env tools keep the
// narrower isValidHostname: their hosts go to ssh / ssh-keygen / ssh-keyscan argv
// positionally.
export const INVALID_SSH_HOST_SUGGESTION =
  "Use a hostname, ssh_config alias or IPv4 address (letters, digits, dots, underscores and hyphens, not starting with a hyphen; an internationalized name such as bücher.de is accepted too), or an IPv6 literal, bare (::1, fe80::1%eth0) or bracketed ([::1], [fe80::1%eth0]). Pass the port separately, not as host:port.";

/** `[x]` where x is an IPv6 literal (zone id allowed) -> x; anything else -> null. */
export function bracketedIpv6Inner(host: string): string | null {
  if (host.length < 3 || !host.startsWith("[") || !host.endsWith("]")) return null;
  const inner = host.slice(1, -1);
  return isIP(inner) === 6 ? inner : null;
}

// Unicode controls, format characters (zero-width, bidi overrides) and separators.
// UTS #46 maps some of them to nothing, so domainToASCII alone would let a host carry
// an invisible character the resolver is then handed verbatim.
const UNICODE_CONTROL_OR_SPACE = /[\p{C}\p{Z}]/u;

/**
 * An internationalized hostname such as `bücher.de`. OpenSSH's own valid_hostname
 * accepts UTF-8, and the connection path dialed these directly before it had a host
 * check (Node's resolver handles them). The rule is deliberately narrow:
 *
 *   - no leading '-' (checked on the raw text, since punycode moves it inside),
 *   - at least one non-ASCII character (an all-ASCII host is isValidHostname's job),
 *   - every ASCII character is a letter, digit, '.', '_' or '-' -- the same set
 *     isValidHostname allows, so no ':', '@', '/', '%', whitespace or shell syntax
 *     (domainToASCII would percent-decode `%41`, so this must not be left to it),
 *   - no Unicode control, format or separator character (a soft hyphen, which IDNA
 *     maps to nothing, is a format character -- so `­-x` cannot hide a '-'),
 *   - and its IDNA (punycode) form, `url.domainToASCII`, is non-empty and passes
 *     isValidHostname (length, and characters the mapping produced).
 *
 * Such a host never reaches an argv: `ssh -G` and the known_hosts lookups only take
 * isValidHostname's shapes and skip it, exactly as before the check existed.
 */
export function isInternationalHostname(host: string): boolean {
  // Checked on the raw text: punycode hides a leading '-' ("-bücher" -> "xn---bcher-kva").
  if (host.startsWith("-")) return false;
  const asciiChars = [...host].filter((c) => (c.codePointAt(0) ?? 0) < 0x80).join("");
  if (asciiChars.length === host.length) return false;
  if (!/^[a-zA-Z0-9._-]*$/.test(asciiChars)) return false;
  if (UNICODE_CONTROL_OR_SPACE.test(host)) return false;
  const ascii = domainToASCII(host);
  return ascii !== "" && isValidHostname(ascii);
}

export function isValidSshHost(host: string): boolean {
  if (typeof host !== "string") return false; // library callers are not type-checked
  return (
    isValidHostname(host) || isIP(host) === 6 || bracketedIpv6Inner(host) !== null || isInternationalHostname(host)
  );
}

/** Default kill timeout for every runArgs child. */
export const RUN_ARGS_TIMEOUT_MS = 10000;

export interface RunArgsOptions {
  /**
   * Child-env overrides merged on top of a copy of process.env. A key mapped to
   * `undefined` is DELETED from the copy (so the child does not inherit it). Omit
   * the option entirely and the child inherits process.env unchanged.
   */
  env?: Record<string, string | undefined>;
  /** Kill timeout for the child. Defaults to RUN_ARGS_TIMEOUT_MS; tests shorten it. */
  timeoutMs?: number;
}

/** What one runArgs / runArgsAsync child produced: see the two functions. */
export interface RunArgsResult {
  stdout: string;
  ok: boolean;
  /**
   * The child's exit status when it ran and exited non-zero; absent on success, a spawn
   * failure, a timeout or a signal. `stdout` alone cannot tell "exited 1 silently" apart
   * from a failure: with both streams empty it carries the error's own message.
   */
  exitCode?: number;
}

// The child env for an `env` override: a copy of process.env with the overrides applied
// (undefined deletes). Undefined when there is no override, so the child inherits.
function childEnv(overrides: RunArgsOptions["env"]): Record<string, string> | undefined {
  if (!overrides) return undefined;
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v === "string") env[k] = v;
  }
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

// The note both variants append when THEY killed the child at its timeout: the spawn
// error says ETIMEDOUT (sync) or nothing at all (async), neither of which carries the
// "timed out" marker the classifiers look for. ssh's ConnectTimeout=5 is per address,
// so a host with two dead addresses or slow DNS reaches this.
function timedOutNote(cmd: string, timeoutMs: number): string {
  return `${cmd} timed out after ${timeoutMs / 1000}s and was killed`;
}

// Same cap as execFileSync's default, stated so the two variants cannot drift: a child
// that floods past it is killed and reported as a failure carrying what it printed.
const RUN_ARGS_MAX_BUFFER = 1024 * 1024;

/**
 * SYNCHRONOUS: the whole MCP server stops for the child's lifetime (every tool call, every
 * pooled connection's keepalive, every handshake in flight). New code wants
 * runArgsAsync; the callers left on this one each say why they cannot await.
 */
export function runArgs(cmd: string, args: string[], options: RunArgsOptions = {}): RunArgsResult {
  const env = childEnv(options.env);
  const timeoutMs = options.timeoutMs ?? RUN_ARGS_TIMEOUT_MS;
  try {
    // windowsHide: oam 0.19.1 stopped giving every child CREATE_NO_WINDOW, and Node
    // never did, so without it each ssh / ssh-add / ssh-keygen probe can flash a console.
    const stdout = execFileSync(cmd, args, {
      env,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: RUN_ARGS_MAX_BUFFER,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    return { stdout: stdout.trim(), ok: true };
  } catch (e: unknown) {
    // Capture both stdout and stderr — many SSH commands (ssh -T, ssh-add) output to stderr
    const err = e as { stdout?: Buffer; stderr?: Buffer; message?: string; code?: string; status?: unknown };
    const stdout = err.stdout?.toString().trim() || "";
    const stderr = err.stderr?.toString().trim() || "";
    // A child killed by our own timeout throws with code ETIMEDOUT, usually empty
    // streams, and the message "spawnSync <cmd> ETIMEDOUT" -- which carries none of the
    // markers the classifiers look for ("timed out" is not a substring of ETIMEDOUT).
    // Say "timed out" in words so it classifies as a timeout.
    if (err.code === "ETIMEDOUT") {
      return { stdout: [stdout, stderr, timedOutNote(cmd, timeoutMs)].filter(Boolean).join("\n"), ok: false };
    }
    const output = [stdout, stderr].filter(Boolean).join("\n") || err.message || "";
    return { stdout: output, ok: false, ...(typeof err.status === "number" ? { exitCode: err.status } : {}) };
  }
}

/**
 * runArgs without blocking the event loop: the same argv, env handling, timeout, console
 * hiding, buffer cap and result shape -- trimmed stdout ALONE on a zero exit (stderr is
 * dropped there, as runArgs drops it; ssh-keygen -R's miss line depends on that, see
 * env.ts), stdout and stderr joined on any failure, the "timed out after Ns and was
 * killed" note when the timeout killed the child, and the spawn error's message when
 * both streams are empty. Never rejects: every failure is `ok: false`, as with runArgs.
 */
export function runArgsAsync(cmd: string, args: string[], options: RunArgsOptions = {}): Promise<RunArgsResult> {
  const env = childEnv(options.env);
  const timeoutMs = options.timeoutMs ?? RUN_ARGS_TIMEOUT_MS;
  return new Promise<RunArgsResult>((resolve) => {
    const done = (
      err: (Error & { code?: unknown; killed?: boolean; signal?: unknown }) | null,
      out: unknown,
      errOut: unknown,
    ) => {
      const stdout = String(out ?? "").trim();
      if (!err) {
        resolve({ stdout, ok: true });
        return;
      }
      const stderr = String(errOut ?? "").trim();
      // execFile marks a child IT killed (the timeout) with `killed` and no exit code;
      // the maxBuffer kill instead carries a string code of its own.
      if (err.killed === true && typeof err.code !== "string") {
        resolve({ stdout: [stdout, stderr, timedOutNote(cmd, timeoutMs)].filter(Boolean).join("\n"), ok: false });
        return;
      }
      // execFile puts a non-zero exit status in `code` (a number); a spawn error's is a string.
      resolve({
        stdout: [stdout, stderr].filter(Boolean).join("\n") || err.message || "",
        ok: false,
        ...(typeof err.code === "number" ? { exitCode: err.code } : {}),
      });
    };
    try {
      const child = execFile(
        cmd,
        args,
        { env, encoding: "utf8", timeout: timeoutMs, maxBuffer: RUN_ARGS_MAX_BUFFER, windowsHide: true },
        done,
      );
      // execFileSync hands the child an stdin that is closed at once; execFile leaves the
      // pipe OPEN. A child that reads it (ssh-add asking for a passphrase, see loadKey in
      // env.ts) would then sit until the timeout instead of failing at once on EOF.
      child?.stdin?.on("error", () => {});
      child?.stdin?.end();
    } catch (e: unknown) {
      // execFile throws synchronously only for invalid arguments; fold it like a spawn error.
      done(e as Error, "", "");
    }
  });
}

/** The Windows OpenSSH agent's default named pipe. */
export const WINDOWS_AGENT_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";

/**
 * The child-env override that points ssh-add at `socket`. The DEFAULT Windows pipe
 * is reached by leaving SSH_AUTH_SOCK unset (Windows ssh-add falls back to it), and
 * unsetting rather than omitting keeps a stale inherited value from redirecting it.
 * Every other socket -- a Unix path, or a CUSTOM named pipe (a pageant bridge,
 * gpg-agent, a password manager) -- is passed through as SSH_AUTH_SOCK, so the
 * agent that answers is the one the caller asked about. Pipe names are
 * case-insensitive on Windows.
 */
export function agentChildEnv(socket: string): Record<string, string | undefined> {
  return socket.toLowerCase() === WINDOWS_AGENT_PIPE ? { SSH_AUTH_SOCK: undefined } : { SSH_AUTH_SOCK: socket };
}

/**
 * The PowerShell line that starts Windows' OpenSSH agent service and keeps it starting
 * at boot. One spelling for every message that suggests it (here and env.ts).
 */
export const WINDOWS_AGENT_START_COMMAND =
  "Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent";

/** The platform's own "start an agent" remedy. */
export function agentStartSuggestion(): string {
  return process.platform === "win32"
    ? `Start the Windows OpenSSH agent: ${WINDOWS_AGENT_START_COMMAND}`
    : 'Start ssh-agent: eval "$(ssh-agent -s)"';
}

// "no identities" is a SUCCESSFUL probe -- the agent answered, it just holds nothing.
// Some builds report it with a non-zero exit and some with a zero one, so it is
// tested before the exit code on every channel. (Covers "The agent has no identities.")
const agentHasNoIdentities = (output: string): boolean => output.includes("no identities");

/**
 * The second ssh-add to try when the bare one could not reach the DEFAULT Windows pipe:
 * Win32-OpenSSH's own copy in System32, when it is installed. The pipe is reached by
 * running ssh-add with SSH_AUTH_SOCK unset, and only Win32-OpenSSH then falls back to
 * it; an MSYS / Git-for-Windows ssh-add (the bare name when the MCP host was launched
 * from Git Bash) says "Could not open a connection" instead, while ssh2 dials the pipe
 * itself. Undefined off Windows or with no System32 copy. env.ts's probeAgent makes the
 * same retry (win32SshAddFallback there).
 */
export function win32SystemSshAdd(): string | undefined {
  if (process.platform !== "win32") return undefined;
  const system32 = join(process.env.SystemRoot || "C:\\Windows", "System32", "OpenSSH", "ssh-add.exe");
  return existsSync(system32) ? system32 : undefined;
}

export async function checkSshAgent(): Promise<DiagnosticResult> {
  const isWindows = process.platform === "win32";
  // SSH_AUTH_SOCK naming the default pipe in any spelling (ssh2 and MSYS write
  // `//./pipe/openssh-ssh-agent`) IS the pipe: probe it as the pipe, never call it stale.
  const rawSock = process.env.SSH_AUTH_SOCK;
  const sock =
    isWindows && rawSock && rawSock.replace(/\//g, "\\").toLowerCase() === WINDOWS_AGENT_PIPE ? undefined : rawSock;

  if (sock) {
    const { stdout, ok } = await runArgsAsync("ssh-add", ["-l"]);
    if (agentHasNoIdentities(stdout)) {
      return {
        status: "warning",
        message: "ssh-agent is running but has no keys loaded. Run: ssh-add <key-path>",
      };
    }
    if (ok) return { status: "ok", message: `ssh-agent running with keys:\n${stdout}` };

    // Any other ssh-add failure means the agent did not answer. Do NOT fall through to
    // "ok" on an unrecognised phrasing: that reported a dead agent as healthy.
    // On Windows a set-but-stale SSH_AUTH_SOCK (a leftover WSL / Git Bash path) is
    // common while the OpenSSH service is up, so try the named pipe next -- the same
    // fall-through ensureAgent (env.ts) makes -- instead of blaming a working agent.
    if (!isWindows) {
      return {
        status: "error",
        message: stdout.includes("Could not open a connection")
          ? `SSH_AUTH_SOCK is set to "${sock}" but the agent is not reachable. The agent process may have died. Run: eval "$(ssh-agent -s)"`
          : `SSH_AUTH_SOCK is set to "${sock}" but ssh-add could not query the agent: ${stdout || "no output"}. Run: eval "$(ssh-agent -s)"`,
      };
    }
  } else if (!isWindows) {
    return {
      status: "error",
      message: "SSH_AUTH_SOCK is not set. ssh-agent is not running or not exported to this shell.",
    };
  }

  // win32: the OpenSSH agent service's named pipe, reached with SSH_AUTH_SOCK unset --
  // by the bare ssh-add, else (an MSYS one on PATH) by System32's (win32SystemSshAdd).
  const pipeEnv = { env: agentChildEnv(WINDOWS_AGENT_PIPE) };
  let { stdout, ok } = await runArgsAsync("ssh-add", ["-l"], pipeEnv);
  const system32 = !ok && !agentHasNoIdentities(stdout) ? win32SystemSshAdd() : undefined;
  if (system32 !== undefined) ({ stdout, ok } = await runArgsAsync(system32, ["-l"], pipeEnv));
  const reachable = ok || agentHasNoIdentities(stdout);
  if (reachable && sock) {
    // The pipe answers, but SSH_AUTH_SOCK still names a dead socket, and the
    // connection path honours SSH_AUTH_SOCK first -- so connections will not reach
    // this agent until the variable is unset. A warning, not an error: the agent is fine.
    return {
      status: "warning",
      message: `Windows OpenSSH agent is running, but SSH_AUTH_SOCK is set to "${sock}", where no agent answers, and connections use SSH_AUTH_SOCK first. Unset SSH_AUTH_SOCK so every tool reaches the agent through its named pipe.`,
    };
  }
  if (agentHasNoIdentities(stdout)) {
    return {
      status: "warning",
      message: "Windows OpenSSH agent is running but has no keys loaded. Run: ssh-add <key-path>",
    };
  }
  if (ok) return { status: "ok", message: `Windows OpenSSH agent running with keys:\n${stdout}` };
  return {
    status: "error",
    message: sock
      ? `SSH_AUTH_SOCK is set to "${sock}" but no agent answers there, and the Windows OpenSSH Authentication Agent is not running either. Start it: ${WINDOWS_AGENT_START_COMMAND}`
      : `Windows OpenSSH Authentication Agent is not running. Start it: ${WINDOWS_AGENT_START_COMMAND}`,
  };
}

// The largest file the key scan reads. A private key is at most a few KB -- a 16384-bit
// RSA key, the largest ssh-keygen makes, is about 13 KB as PEM or OpenSSH -- so 1 MiB
// leaves a wide margin while bounding the synchronous read.
const MAX_KEY_FILE_BYTES = 1024 * 1024;

export interface PrivateKeyCandidate {
  name: string;
  path: string;
  /** The file's content, read through the same descriptor that passed the regular-file check. */
  content: string;
}

/**
 * Reads one ~/.ssh entry as a private-key candidate, or null when it is not one.
 *
 * Open once, then stat and read through the descriptor, so the content checked for a
 * key comes from the file that passed the regular-file check -- a by-path stat
 * followed by a by-path read can be swapped in between. O_NONBLOCK keeps the open
 * from hanging on a FIFO and O_NOCTTY keeps a tty from becoming the controlling
 * terminal; fstat then rejects both as not a regular file. Both flags are POSIX-only,
 * and undefined on Windows.
 *
 * A file larger than MAX_KEY_FILE_BYTES is not a key and is never read: this runs
 * synchronously on every ssh_diagnose / listSshKeys, and a stray backup tarball or
 * session log in ~/.ssh was read and UTF-8 decoded whole on the event loop.
 */
function readKeyCandidate(sshDir: string, name: string): PrivateKeyCandidate | null {
  const filePath = join(sshDir, name);
  let fd: number | undefined;
  try {
    fd = openSync(filePath, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOCTTY ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > MAX_KEY_FILE_BYTES) return null;
    const content = readFileSync(fd, "utf8");
    return content.includes("PRIVATE KEY") ? { name, path: filePath, content } : null;
  } catch {
    return null; // unreadable: not a usable key
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * The one ~/.ssh private-key scan, shared by `checkSshKeys` below and
 * `listSshKeysDetailed` in env.ts so the two cannot disagree about what is a key.
 * Skips *.pub, dotfiles and SSH_NON_KEY_FILES, then keeps the regular files whose
 * content carries a private-key marker. THROWS when readdir fails, so a caller can
 * tell "unreadable" from "empty".
 */
export function scanPrivateKeyFiles(sshDir: string): PrivateKeyCandidate[] {
  const out: PrivateKeyCandidate[] = [];
  for (const name of readdirSync(sshDir)) {
    if (name.endsWith(".pub") || name.startsWith(".") || SSH_NON_KEY_FILES.has(name)) continue;
    const candidate = readKeyCandidate(sshDir, name);
    if (candidate) out.push(candidate);
  }
  return out;
}

const DEFAULT_KEY_NAMES = ["id_ed25519", "id_rsa", "id_ecdsa"];

/**
 * What else can authenticate when ~/.ssh holds no private-key file -- diagnose() passes
 * them from the agent check and the target's `ssh -G`. Without them (the auto-diagnose
 * path in ssh.ts) checkSshKeys keeps its plain ~/.ssh answer.
 */
export interface KeyAlternatives {
  /** The agent check found keys loaded AND that agent is the one this host offers. */
  agentHasKeys?: boolean;
  /** Readable private-key files ssh_config's IdentityFile names for the target. */
  identityFiles?: readonly string[];
  /** ssh_config's IdentityAgent for the target when it names an agent other than SSH_AUTH_SOCK's (see classifyIdentityAgent). */
  identityAgent?: string;
}

/**
 * ~/.ssh's private-key files. With none there, `alternatives` decide: keys in the agent,
 * or a readable IdentityFile elsewhere, are a normal working setup (a 1Password /
 * Secretive / gpg-agent user keeps only *.pub in ~/.ssh), so the check is ok; an
 * IdentityAgent this check cannot see into is a warning; nothing at all stays the error
 * that suggests generating a key. Reporting ERROR and "generate a key" for an agent-only
 * setup that ssh_exec authenticates with was wrong.
 */
export function checkSshKeys(alternatives: KeyAlternatives = {}): DiagnosticResult {
  const sshDir = join(homedir(), ".ssh");

  if (!existsSync(sshDir)) {
    return (
      keyAlternativesResult("~/.ssh does not exist", alternatives) ?? {
        status: "error",
        message: "~/.ssh directory does not exist. Run: mkdir -p ~/.ssh && chmod 700 ~/.ssh",
      }
    );
  }

  let names: string[];
  try {
    names = scanPrivateKeyFiles(sshDir).map((c) => c.name);
  } catch {
    // readdir failed: the default names can still be opened directly.
    names = DEFAULT_KEY_NAMES.filter((n) => readKeyCandidate(sshDir, n) !== null);
  }
  // Default-named keys first, in their conventional order, then the rest as found.
  const found = [
    ...DEFAULT_KEY_NAMES.filter((n) => names.includes(n)),
    ...names.filter((n) => !DEFAULT_KEY_NAMES.includes(n)),
  ];

  if (found.length === 0) {
    return (
      keyAlternativesResult("No private key files in ~/.ssh/", alternatives) ?? {
        status: "error",
        message: 'No SSH private keys found in ~/.ssh/. Generate one: ssh-keygen -t ed25519 -C "your@email.com"',
      }
    );
  }

  return { status: "ok", message: `Found SSH keys: ${found.join(", ")}` };
}

// checkSshKeys' answer when ~/.ssh has no key but something else can authenticate.
function keyAlternativesResult(lead: string, alt: KeyAlternatives): DiagnosticResult | undefined {
  if (alt.identityFiles !== undefined && alt.identityFiles.length > 0) {
    return { status: "ok", message: `${lead}, but ssh_config's IdentityFile names: ${alt.identityFiles.join(", ")}` };
  }
  if (alt.agentHasKeys) {
    return { status: "ok", message: `${lead}, but the agent holds keys (see SSH Agent), which connections offer` };
  }
  if (alt.identityAgent !== undefined) {
    return {
      status: "warning",
      message: `${lead}. ssh_config sets IdentityAgent ${alt.identityAgent} for this host; connections offer its keys, which this check cannot list.`,
    };
  }
  return undefined;
}

/**
 * The IdentityFile entries from `ssh -G` that are readable private-key files, as
 * paths Node opens: `~` and an MSYS drive path (`/c/...`) translated as
 * knownHostsFilePath does. An MSYS-root path (`/etc/...` on Windows) would need a
 * cygpath spawn, so it is not checked (an IdentityFile there is not realistic).
 */
function readableIdentityFiles(raws: readonly string[]): string[] {
  const out: string[] = [];
  for (const raw of raws) {
    const { path, msysRoot } = knownHostsFilePathParts(raw, process.platform, homedir(), false);
    if (msysRoot) continue;
    if (readKeyCandidate(dirname(path), basename(path)) !== null && !out.includes(path)) out.push(path);
  }
  return out;
}

export interface ConfigLookupResult {
  hostname: string;
  user: string;
  port: string;
  identityFile: string[];
  proxyJump?: string;
  proxyCommand?: string;
  /** keyword -> value; the LAST line wins for a keyword `ssh -G` repeats. No identityfile. */
  all: Record<string, string>;
  /**
   * keyword -> every value, in ssh's order. `ssh -G` prints one line per value for
   * identityfile, certificatefile, local/remote/dynamicforward, sendenv and setenv,
   * which `all` collapses to the last.
   */
  multi: Record<string, string[]>;
  raw: string;
}

/**
 * The login and port a lookup resolves for, when the CALLER supplied them. `ssh -G`
 * evaluates `Match user` against the -l login and expands %r / %p (IdentityAgent,
 * ControlPath, ...) with the -l / -p values; without them it answers for the config's
 * User / Port, i.e. for someone else.
 */
export interface SshGTarget {
  user?: string;
  port?: number;
}

// The characters OpenSSH's client refuses in a command-line login (ssh.c valid_ruser),
// re-measured on OpenSSH_10.6p2: `ssh -G -l 'a;b' foo` exits 255 with "remote username
// contains invalid characters", and the same for ' ` " & < > | ( ) { } \ $, a control
// character, a leading `-`, and whitespace followed by `-`. "Whitespace" is C isspace()
// (space, \t \n \v \f \r -- the latter already \p{Cc}), not JS `\s`, which would also
// refuse e.g. NO-BREAK SPACE + `-`, a login ssh accepts. Windows OpenSSH 9.5p2 accepts
// `\` and `$`; they stay refused because MSYS ssh (often first on PATH) does not.
const SSH_REFUSED_LOGIN_CHARS = /['`";&<>|(){}\\$\p{Cc}]| -/u;

// Glob metacharacters. ssh accepts them, but MSYS /usr/bin/ssh glob-expands the argv
// node hands it (measured: `ssh -G -l '*' -- foo` in a cwd holding abc/axc/zzz printed
// `user abc` / `hostname axc` -- the file names took over the login AND the host). No
// quoting survives that, so such a login is left out of -l on every platform.
const ARGV_GLOB_CHARS = /[*?[\]{}]/;

/** True when ssh accepts `user` as `-l <user>`; an empty login counts as not given. */
export function sshLoginIsArgvSafe(user: string): boolean {
  return user !== "" && !user.startsWith("-") && !SSH_REFUSED_LOGIN_CHARS.test(user) && !ARGV_GLOB_CHARS.test(user);
}

/**
 * The `ssh -G` argv for `host` as `target` would dial it: -l / -p exactly when the caller
 * gave them, then `--` so the host can never be read as an option.
 *
 * A login ssh itself refuses is LEFT OUT rather than passed: ssh would exit 255 and the
 * host would lose its whole ssh_config resolution (HostName, Port, ProxyJump), while
 * ssh2 can still log in as e.g. `DOMAIN\svc`. Such a lookup answers for the config user,
 * as every lookup did before -l was passed. A login starting with `-` never gets here:
 * both callers refuse it outright, since it is no login at all. A port outside 1..65535
 * is left out likewise (ssh: "Bad port"); the dial reports its own error for it.
 */
export function sshGArgs(host: string, target: SshGTarget = {}): string[] {
  const args = ["-G"];
  if (target.user !== undefined && sshLoginIsArgvSafe(target.user)) args.push("-l", target.user);
  const port = target.port;
  if (port !== undefined && Number.isInteger(port) && port >= 1 && port <= 65535) args.push("-p", String(port));
  args.push("--", host);
  return args;
}

// Defined here rather than in env.ts (which re-exports it) because diagnose() needs it
// and env.ts imports this module.
//
// `target` should carry whatever user / port the caller will actually connect with, so
// the answer matches what ssh_exec resolves for the same call (resolveConfig passes the
// same -l / -p through sshGArgs).
export async function configLookup(
  host: string,
  target: SshGTarget = {},
): Promise<ConfigLookupResult | { error: string }> {
  if (!isValidHostname(host)) {
    return { error: `Invalid hostname: "${host}"` };
  }
  if (target.user?.startsWith("-")) {
    return { error: `Invalid username: "${target.user}"` };
  }

  const { stdout, ok } = await runArgsAsync("ssh", sshGArgs(host, target));
  if (!ok) {
    return { error: `Failed to resolve SSH config for ${host}: ${stdout}` };
  }

  const { all, identityFiles, multi } = parseSshConfigOutput(stdout);

  return {
    hostname: all.hostname || host,
    user: all.user || "",
    port: all.port || "22",
    identityFile: identityFiles,
    proxyJump: all.proxyjump && all.proxyjump !== "none" ? all.proxyjump : undefined,
    proxyCommand: all.proxycommand && all.proxycommand !== "none" ? all.proxycommand : undefined,
    all,
    multi,
    raw: stdout,
  };
}

/** The host and port a tool that bypasses ssh_config (ssh-keyscan, ssh-keygen) must use. */
export interface ScanTarget {
  host: string;
  port: number;
  /** True when ssh_config changed the host or supplied the port. */
  fromConfig: boolean;
  /**
   * ssh_config's HostKeyAlias: the ONE name OpenSSH (and ssh_exec's verifier) looks the
   * host up under in known_hosts, bare whatever the port. Absent when unset.
   */
  hostKeyAlias?: string;
  /** The known_hosts files `ssh -G` named; absent without a usable `ssh -G`. */
  knownHostsFiles?: KnownHostsFiles;
}

/**
 * A resolved HostName as a ScanTarget host, or null when it cannot be one: a plain name
 * or a bracketed IPv6 literal as is, and an internationalized name as its punycode --
 * the spelling knownHostsLookupName (and so ssh_exec's verifier) looks it up under and
 * ssh-keyscan of the DNS name records, so no Unicode reaches an argv. Keeping the alias
 * for an IDN made the check look up, and the advice scan, a name ssh-keyscan cannot
 * resolve. A zone-id IPv6 literal (`fe80::1%eth0`) has no known_hosts lookup name, so it
 * still keeps the alias.
 */
function scanTargetHostName(candidate: string): string | null {
  if (isValidHostname(candidate)) return candidate;
  const name = knownHostsLookupName(candidate);
  if (name === null) return null;
  return name.includes(":") ? `[${name}]` : name;
}

/**
 * Resolves an ssh_config alias the way ssh_exec dials it, for the tools that do NOT read
 * ssh_config: ssh-keyscan and the `ssh-keygen -F/-R` known_hosts lookups. Given `web`
 * with `HostName 10.0.0.5` / `Port 2222`, scanning or looking up `web` at :22 checks a
 * name and port ssh_exec never uses. An explicit `port` wins, then the config's Port,
 * then 22. Without a usable `ssh -G` this is the host as given at port 22 (the old
 * behaviour). The HostName comes from operator config, but it still has to pass
 * isValidHostname before it can reach an argv; a bare IPv6 HostName is bracketed to
 * pass, an IDN becomes its punycode (scanTargetHostName), and anything else that fails
 * keeps the alias. Callers validate `host`.
 */
export async function resolveScanTarget(host: string, port?: number, user?: string): Promise<ScanTarget> {
  return (await resolveScanTargetWithConfig(host, port, user)).target;
}

// resolveScanTarget plus the `ssh -G` answer it came from (undefined without one), so
// diagnose() reads the IdentityFile / IdentityAgent from the same single spawn.
async function resolveScanTargetWithConfig(
  host: string,
  port?: number,
  user?: string,
): Promise<{ target: ScanTarget; cfg?: ConfigLookupResult }> {
  const asGiven: ScanTarget = { host, port: port ?? 22, fromConfig: false };
  // The probe's login and port go to `ssh -G` too: a `Match user` block can set the
  // HostName, and it must be the one the probe (and ssh_exec) actually dialed.
  const cfg = await configLookup(host, { user, port });
  if ("error" in cfg) return { target: asGiven };

  const raw = cfg.hostname;
  const candidate = isIP(raw) === 6 ? `[${raw}]` : raw;
  // ssh -G lowercases an unconfigured host, so a case-only change is not a resolution.
  const resolvedHost = candidate.toLowerCase() !== host.toLowerCase() ? (scanTargetHostName(candidate) ?? host) : host;
  const cfgPort = Number(cfg.port);
  const resolvedPort = port ?? (Number.isInteger(cfgPort) && cfgPort >= 1 && cfgPort <= 65535 ? cfgPort : 22);
  const hostKeyAlias = cfg.all.hostkeyalias || undefined;
  const target: ScanTarget = {
    host: resolvedHost,
    port: resolvedPort,
    fromConfig: resolvedHost !== host || (port === undefined && resolvedPort !== 22),
    ...(hostKeyAlias !== undefined ? { hostKeyAlias } : {}),
    knownHostsFiles: await knownHostsFilesFromSshGAsync(cfg.all),
  };
  return { target, cfg };
}

// ---------------------------------------------------------------------------
// known_hosts: which files, under which name. Shared by checkKnownHosts here and the
// connection verifier in ssh.ts (buildHostVerifier), so the two cannot disagree about
// where a host is pinned. ssh.ts runs its own `ssh-keygen` through the runArgsAsync it
// imports (tests replace that binding), using knownHostsLookupArgs /
// interpretKnownHostsLookup from here.
// ---------------------------------------------------------------------------

/**
 * One known_hosts file. `implicit` marks ssh-keygen's OWN default (~/.ssh/known_hosts),
 * used when no `ssh -G` answer named the files: it is looked up with a bare
 * `ssh-keygen -F <name>` and no -f, the exact argv every lookup used before files were
 * read, so ssh-keygen (not an existsSync) decides whether it is there.
 */
export interface KnownHostsFile {
  path: string;
  implicit?: boolean;
  /**
   * A GlobalKnownHostsFile. Editing one needs root (an elevated shell on Windows), so
   * the removal advice splits it out of the user-file chain, and ssh_known_hosts_fix
   * reports it rather than edits it.
   */
  global?: boolean;
}

/** The known_hosts files one lookup consults, in OpenSSH's order: user, then global. */
export interface KnownHostsFiles {
  /** UserKnownHostsFile, in order. The FIRST is the only file ssh_known_hosts_fix writes. */
  user: KnownHostsFile[];
  /** GlobalKnownHostsFile, in order. Read-only to everything here, as in OpenSSH. */
  global: KnownHostsFile[];
  /**
   * ssh -G's KnownHostsCommand, when ssh_config sets one: a host-key source the verifier
   * never consults, which the probe therefore switches off (probeOptions). Absent when
   * unset (ssh -G prints no line then) or without a usable ssh -G.
   */
  command?: string;
}

/** User files first, then global: the order OpenSSH loads them in (sshconnect.c). */
export function knownHostsFileList(files: KnownHostsFiles): KnownHostsFile[] {
  return [...files.user, ...files.global];
}

/**
 * OpenSSH's defaults (readconf.c fill_default_options): ~/.ssh/known_hosts and
 * ~/.ssh/known_hosts2, then /etc/ssh/ssh_known_hosts{,2} -- on Win32-OpenSSH
 * %PROGRAMDATA%\ssh\ssh_known_hosts{,2}. Used when `ssh -G` named no files (no ssh
 * client, or the host never reached `ssh -G`, as an IDN does not). The first is
 * `implicit`, so that lookup keeps its pre-file-list argv.
 */
export function defaultKnownHostsFiles(
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): KnownHostsFiles {
  // Spelled out rather than join()ed for POSIX, so a win32 host computing them for
  // `platform: "linux"` (tests) still gets `/etc/ssh/...`.
  const global = (name: string) => (platform === "win32" ? join(programData(), "ssh", name) : `/etc/ssh/${name}`);
  return {
    user: [{ path: join(home, ".ssh", "known_hosts"), implicit: true }, { path: join(home, ".ssh", "known_hosts2") }],
    global: [
      { path: global("ssh_known_hosts"), global: true },
      { path: global("ssh_known_hosts2"), global: true },
    ],
  };
}

function programData(): string {
  return process.env.PROGRAMDATA || process.env.ProgramData || "C:\\ProgramData";
}

/**
 * The files from `ssh -G`'s `userknownhostsfile` / `globalknownhostsfile` lines. Both
 * builds always print both lines (measured, OpenSSH_10.6p2 MSYS and
 * OpenSSH_for_Windows_9.5p2), a user file's tokens and `~` already expanded (a global
 * file's never are: knownHostsFilePath); a keyword that is
 * absent anyway (a stubbed or exotic ssh) keeps its default half.
 */
export function knownHostsFilesFromSshG(
  all: Record<string, string | undefined>,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): KnownHostsFiles {
  const defaults = defaultKnownHostsFiles(platform, home);
  const user = (value: string | undefined) =>
    value === undefined
      ? defaults.user
      : splitKnownHostsFileList(value).map((raw) => ({ path: knownHostsFilePath(raw, platform, home) }));
  const global = (value: string | undefined) =>
    value === undefined
      ? defaults.global
      : splitKnownHostsFileList(value).map((raw) => ({
          path: knownHostsFilePath(raw, platform, home, true),
          global: true,
        }));
  const command = all.knownhostscommand?.trim();
  return {
    user: user(all.userknownhostsfile),
    global: global(all.globalknownhostsfile),
    ...(command && command.toLowerCase() !== "none" ? { command } : {}),
  };
}

/**
 * knownHostsFilesFromSshG with every MSYS-root path's `cygpath` run asynchronously
 * first (warmMsysRootPath), so the sync call it ends in only reads the memo. The answer
 * is identical; only the spawn moves off the event loop.
 */
export async function knownHostsFilesFromSshGAsync(
  all: Record<string, string | undefined>,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): Promise<KnownHostsFiles> {
  if (platform === "win32") {
    const raws = [
      ...(all.userknownhostsfile === undefined ? [] : splitKnownHostsFileList(all.userknownhostsfile)).map(
        (raw) => [raw, false] as const,
      ),
      ...(all.globalknownhostsfile === undefined ? [] : splitKnownHostsFileList(all.globalknownhostsfile)).map(
        (raw) => [raw, true] as const,
      ),
    ];
    await Promise.all(
      raws.map(([raw, global]) => {
        const { path, msysRoot } = knownHostsFilePathParts(raw, platform, home, global);
        return msysRoot ? warmMsysRootPath(path) : undefined;
      }),
    );
  }
  return knownHostsFilesFromSshG(all, platform, home);
}

/**
 * Split one `ssh -G` file-list line. ssh joins the paths with single spaces and quotes
 * nothing (`UserKnownHostsFile "C:/a b/kh" /c/x` prints `C:/a b/kh /c/x`), so a space
 * splits only where a new ABSOLUTE path starts -- `/`, `\`, `~`, a drive letter, or
 * Win32-OpenSSH's `__PROGRAMDATA__` -- and `C:\Users\John Smith/.ssh/known_hosts`
 * survives whole. `none` (no files of that kind) yields nothing.
 */
export function splitKnownHostsFileList(value: string): string[] {
  return value
    .trim()
    .split(/ +(?=[A-Za-z]:[\\/]|[\\/~]|__PROGRAMDATA__)/)
    .map((s) => s.trim())
    .filter((s) => s !== "" && s.toLowerCase() !== "none");
}

/**
 * A path as `ssh -G` printed it, in the spelling Node and ssh-keygen can both open:
 * Win32-OpenSSH's literal `__PROGRAMDATA__` placeholder (it substitutes it only when it
 * opens the file) becomes %PROGRAMDATA%; a leading `~` of a USER file the current
 * user's home (an older ssh prints it unexpanded); and on Windows an MSYS drive path
 * (`/c/Users/...`, what Git for Windows' ssh prints) becomes `C:/Users/...`. An
 * MSYS-root path such as `/etc/ssh/ssh_known_hosts` is asked of `cygpath` once per
 * process; without one it stays as printed, and Node sees no such file there, so it is
 * skipped. A `global` file's `~` is left alone: OpenSSH tilde-expands only
 * UserKnownHostsFile (`ssh -G -o GlobalKnownHostsFile=~/g` prints `~/g`, measured on
 * OpenSSH_10.6p2 MSYS and OpenSSH_for_Windows_9.5p2) and opens that literal path.
 */
export function knownHostsFilePath(
  raw: string,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
  global = false,
): string {
  const { path, msysRoot } = knownHostsFilePathParts(raw, platform, home, global);
  return msysRoot ? (msysRootPath(path) ?? path) : path;
}

// Everything knownHostsFilePath does short of asking cygpath, plus whether the result is
// an MSYS-root path cygpath must translate -- shared with the async warm-up, so the two
// agree on which paths need it.
function knownHostsFilePathParts(
  raw: string,
  platform: NodeJS.Platform,
  home: string,
  global: boolean,
): { path: string; msysRoot: boolean } {
  let path = raw;
  if (path.startsWith("__PROGRAMDATA__")) path = programData() + path.slice("__PROGRAMDATA__".length);
  if (!global) {
    if (path === "~") return { path: home, msysRoot: false };
    if (path.startsWith("~/") || (platform === "win32" && path.startsWith("~\\"))) path = join(home, path.slice(2));
  }
  if (platform === "win32") {
    const drive = /^\/([a-zA-Z])\//.exec(path);
    if (drive) return { path: `${drive[1].toUpperCase()}:/${path.slice(3)}`, msysRoot: false };
    if (path.startsWith("/") && !path.startsWith("//")) return { path, msysRoot: true };
  }
  return { path, msysRoot: false };
}

// Keyed `<ssh.exe>\0<path>`: the answer belongs to the install whose ssh printed the
// path, so a PATH change that picks a different ssh asks again.
const msysRootPaths = new Map<string, string | null>();
const msysRootPathsInFlight = new Map<string, Promise<void>>();

function msysRootAnswer({ stdout, ok }: RunArgsResult): string | null {
  const line = stdout.split(/\r?\n/)[0] ?? "";
  return ok && /^[A-Za-z]:\//.test(line) ? line : null;
}

/**
 * How to map an MSYS-root path for the ssh that printed it: the `cygpath.exe` beside
 * that ssh, else the install root read off its location, else nothing.
 *
 * The cygpath must be the SAME install's. Each MSYS/Cygwin install has its own `/`, and
 * running whichever cygpath came first on PATH (MSYS2's C:/msys64/usr/bin ahead of Git
 * for Windows' ssh, or scoop git vs Program Files git) answered under the wrong root: the
 * global known_hosts file the real ssh reads was skipped, or an unrelated one read.
 * Without a cygpath beside it, the root is the layout's: MSYS2 and Git for Windows keep
 * ssh at `<root>/usr/bin`, Cygwin at `<root>/bin` (measured: scoop git's
 * `apps/git/<ver>/usr/bin/ssh.exe`, whose `/etc/ssh/ssh_known_hosts` cygpath maps to
 * `apps/git/<ver>/etc/ssh/ssh_known_hosts`). The ssh is found by the PATH scan
 * windowsSshIsPosixBuild uses; a non-MSYS ssh (Win32-OpenSSH never prints such a path)
 * or none at all maps nothing, and the path is then skipped as before.
 */
type MsysRootMapper = { ssh: string; cygpath?: string; root?: string } | null;
// Memoized per PATH value: the lookup is a PATH-wide stat scan, run twice per dial (warm,
// then the sync parse) and per global file. A changed PATH scans afresh; an install
// added or removed under an unchanged PATH is seen on the next process.
const msysRootMappers = new Map<string, MsysRootMapper>();

function msysRootMapper(): MsysRootMapper {
  const pathValue = process.env.PATH ?? process.env.Path ?? "";
  let mapper = msysRootMappers.get(pathValue);
  if (mapper === undefined) {
    if (msysRootMappers.size >= 16) msysRootMappers.clear();
    mapper = findMsysRootMapper();
    msysRootMappers.set(pathValue, mapper);
  }
  return mapper;
}

function findMsysRootMapper(): MsysRootMapper {
  const ssh = windowsSshPath();
  if (!ssh) return null;
  const dir = dirname(ssh);
  if (!isPosixRuntimeDir(dir)) return null;
  const cygpath = join(dir, "cygpath.exe");
  if (existsSync(cygpath)) return { ssh, cygpath };
  const lower = (p: string) => basename(p).toLowerCase();
  if (lower(dir) !== "bin") return null;
  const parent = dirname(dir);
  const root = lower(parent) === "usr" ? dirname(parent) : parent;
  return { ssh, root };
}

function derivedMsysRootPath(root: string, path: string): string {
  return root.replaceAll("\\", "/").replace(/\/+$/, "") + path;
}

// SYNC on purpose, and reached in practice only on a memo miss: knownHostsFilePath is
// part of the synchronous `ssh -G` parse that resolveConfig (ssh.ts) must stay able to
// run, and every async caller warms the memo first (knownHostsFilesFromSshGAsync). One
// spawn per distinct (ssh, path) per process, win32 only.
function msysRootPath(path: string): string | null {
  const mapper = msysRootMapper();
  if (!mapper) return null;
  const key = `${mapper.ssh}\0${path}`;
  const hit = msysRootPaths.get(key);
  if (hit !== undefined) return hit;
  const resolved = mapper.cygpath
    ? msysRootAnswer(runArgs(mapper.cygpath, ["-m", "--", path]))
    : derivedMsysRootPath(mapper.root as string, path);
  msysRootPaths.set(key, resolved);
  return resolved;
}

// msysRootPath's memo, filled without blocking. Concurrent warms of one (ssh, path) share
// a spawn.
function warmMsysRootPath(path: string): Promise<void> | undefined {
  const mapper = msysRootMapper();
  if (!mapper?.cygpath) return undefined; // nothing to spawn: the sync path answers at once
  const key = `${mapper.ssh}\0${path}`;
  if (msysRootPaths.has(key)) return undefined;
  let inFlight = msysRootPathsInFlight.get(key);
  if (!inFlight) {
    inFlight = runArgsAsync(mapper.cygpath, ["-m", "--", path]).then((r) => {
      msysRootPaths.set(key, msysRootAnswer(r));
      msysRootPathsInFlight.delete(key);
    });
    msysRootPathsInFlight.set(key, inFlight);
  }
  return inFlight;
}

/**
 * The name a known_hosts lookup uses for `host`, or null when it cannot be one (it is
 * pasted into ssh-keygen argv). Unbracketed (`-F '[::1]'` misses a `::1` line), and an
 * internationalized host goes in as its punycode -- `bücher.de` -> `xn--bcher-kva.de`,
 * the spelling ssh-keyscan of the DNS name records -- so no Unicode ever reaches an
 * argv, and isInternationalHostname's checks stand in front of the conversion.
 */
export function knownHostsLookupName(host: string): string | null {
  let bare = unbracket(host);
  if (isInternationalHostname(bare)) bare = domainToASCII(bare);
  return isValidHostname(bare.includes(":") ? `[${bare}]` : bare) ? bare : null;
}

/**
 * A HostKeyAlias as a known_hosts lookup / entry name, or null when it cannot be one.
 * OpenSSH uses the alias verbatim, and it is common for it NOT to be a plain host name:
 * `HostKeyAlias [ex.com]:2222` (a tunnelled host keeping its real pin) and a bare IPv6
 * `::1` both fail isValidHostname, and ssh -G prints both as written (OpenSSH_10.6p2).
 * Gating on isValidHostname looked up nothing for them, so the verifier treated a
 * pinned host as unknown -- accepting any key. The alias only reaches ssh-keygen through
 * execFile (no shell), so what matters is that it is ONE argv word that is not an
 * option: printable ASCII with no space, no leading `-`. ssh_known_hosts_fix also writes
 * it as an entry's host field, where a leading `#` (comment), `@` (marker), `|` (hashed)
 * or `!` (negation), or a `,` (pattern list) would change what the line means, so those
 * are refused here too: one gate for the verifier, checkKnownHosts and the fix tool.
 */
export function knownHostsAliasName(alias: string): string | null {
  return /^[\x21-\x7e]+$/.test(alias) && !/^[-#@|!]/.test(alias) && !alias.includes(",") ? alias : null;
}

/**
 * The known_hosts spellings to look `host` up under, authoritative first: for port 22
 * the bare name; otherwise `[name]:port`, then the bare name (which can only ACCEPT on
 * that port -- see buildHostVerifier in ssh.ts). With a HostKeyAlias the alias ALONE,
 * bare whatever the port: OpenSSH's get_hostfile_hostname_ipaddr uses it verbatim
 * instead of put_host_port(host, port), and the changed-key refusal it prints names the
 * alias bare on port 56809 (hop-mismatch.test.ts). The alias is gated by
 * knownHostsAliasName, not isValidHostname. An alias that fails it yields [], and the
 * callers must then FAIL CLOSED (buildHostVerifier rejects, checkKnownHosts reports an
 * error): treating it as an unknown host would turn a pinned host into trust-always.
 * [] when the host fails validation.
 */
export function knownHostsSpellings(host: string, port?: number, hostKeyAlias?: string): string[] {
  if (hostKeyAlias !== undefined) {
    const alias = knownHostsAliasName(hostKeyAlias);
    return alias !== null ? [alias] : [];
  }
  const name = knownHostsLookupName(host);
  if (name === null) return [];
  return port && port !== 22 ? [`[${name}]:${port}`, name] : [name];
}

/** The `ssh-keygen` argv that looks `name` up in `file`. */
export function knownHostsLookupArgs(name: string, file: KnownHostsFile): string[] {
  return file.implicit ? ["-F", name] : ["-F", name, "-f", file.path];
}

/**
 * Whether advice about `file` keeps naming the default ~/.ssh/known_hosts: no file
 * (absent when ssh -G was unusable, or said `UserKnownHostsFile none` -- see
 * knownHostsFileTarget), the implicit one, or ssh -G's explicit spelling of it
 * (`/c/Users/x/.ssh/known_hosts` from MSYS ssh and `C:\Users\x/.ssh/known_hosts` from
 * Win32-OpenSSH, both mapped by knownHostsFilePath). Case-insensitive on win32.
 */
export function isDefaultUserKnownHostsFile(
  file: KnownHostsFile | undefined,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): boolean {
  if (file === undefined || file.implicit) return true;
  return samePath(file.path, join(home, ".ssh", "known_hosts"), platform);
}

/** Whether two paths name one file: normalized, and case-insensitive on win32. */
function samePath(a: string, b: string, platform: NodeJS.Platform): boolean {
  const norm = (p: string) => (platform === "win32" ? win32.normalize(p).toLowerCase() : posix.normalize(p));
  return norm(a) === norm(b);
}

/**
 * A known_hosts path as one word of the shell the advice is for: double-quoted unless
 * that shell would expand something inside (`$`, a backtick, `"`, and on POSIX a
 * backslash or a `!`, which interactive bash history-expands inside double quotes),
 * then single-quoted with the quote itself escaped (`'\''` POSIX, `''` PowerShell).
 */
function shellQuotePath(path: string, platform: NodeJS.Platform): string {
  if (platform === "win32") return /[$`"]/.test(path) ? `'${path.replace(/'/g, "''")}'` : `"${path}"`;
  return /["$`\\!]/.test(path) ? `'${path.replace(/'/g, "'\\''")}'` : `"${path}"`;
}

/**
 * The file known_hosts advice works on: the FIRST UserKnownHostsFile ssh -G named (the
 * file OpenSSH records new keys in, the one ssh_known_hosts_fix writes, and one the
 * verifier reads). `undefined` when no files are known (no usable ssh -G): the advice
 * keeps its default ~/.ssh/known_hosts text. `null` for `UserKnownHostsFile none`.
 */
export function firstUserKnownHostsFile(files: KnownHostsFiles | undefined): KnownHostsFile | null | undefined {
  if (files === undefined) return undefined;
  return files.user[0] ?? null;
}

/**
 * The advice for a host whose ssh_config says `UserKnownHostsFile none` (a `null` file,
 * firstUserKnownHostsFile). There is no user file to pin into or remove from: OpenSSH
 * and the verifier read only the GlobalKnownHostsFile then, which nothing here writes,
 * and ssh_known_hosts_fix refuses such a host. Telling the user to append to
 * ~/.ssh/known_hosts (the old fallback) named a file nothing reads for this host.
 */
export const NO_USER_KNOWN_HOSTS_FILE_ADVICE =
  "there is no user known_hosts file to pin it in: ssh_config sets `UserKnownHostsFile none` for this host, so OpenSSH and ssh_exec read only its GlobalKnownHostsFile. Name a UserKnownHostsFile for it in ssh_config, or edit the global file yourself";

/**
 * The file pin advice appends to, quoted for `platform`'s shell -- or undefined when the
 * advice keeps its default ~/.ssh/known_hosts text (isDefaultUserKnownHostsFile).
 * Callers pass firstUserKnownHostsFile; its `null` (`UserKnownHostsFile none`) is
 * handled before this, by NO_USER_KNOWN_HOSTS_FILE_ADVICE.
 */
function knownHostsFileTarget(file: KnownHostsFile | undefined, platform: NodeJS.Platform): string | undefined {
  return file === undefined || isDefaultUserKnownHostsFile(file, platform)
    ? undefined
    : shellQuotePath(file.path, platform);
}

/** The ` -f <file>` an `ssh-keygen -R` line needs to reach this file ("" for the default). */
export function knownHostsFileFlag(
  file: KnownHostsFile | undefined,
  platform: NodeJS.Platform = process.platform,
): string {
  const target = knownHostsFileTarget(file, platform);
  return target === undefined ? "" : ` -f ${target}`;
}

/**
 * Whether a file is worth an `ssh-keygen` spawn: the implicit default always (ssh-keygen
 * judges it, as before), any other file only when it exists -- most of OpenSSH's four
 * defaults do not, and each spawn costs ~0.2s on the dial path.
 */
export function knownHostsFileMayExist(file: KnownHostsFile): boolean {
  return file.implicit === true || existsSync(file.path);
}

/**
 * One `ssh-keygen -F` result: the matched output ("" when nothing matched), or a
 * problem to report. Exit 1 with no output is "no match"; "Cannot stat ... No such file"
 * (exit 255) is a file that vanished, also nothing. Anything else from an explicit file
 * -- "hostkeys_foreach: Permission denied", a dead binary -- is a file we could not
 * read: reported, never fatal, and it pins nothing (OpenSSH likewise warns and moves to
 * the next file). The implicit default keeps its old, silent failure handling.
 */
export function interpretKnownHostsLookup(
  file: KnownHostsFile,
  result: { stdout: string; ok: boolean; exitCode?: number },
): { output: string; problem?: string } {
  if (result.ok) return { output: result.stdout };
  // Exit 1 is ssh-keygen -F's "not found" (both builds, measured); a file it cannot read
  // is fatal(), exit 255. Without this, a miss in any explicitly named file -- with both
  // streams empty, runArgsAsync hands back the error's "Command failed: ..." -- was
  // reported as a file that could not be read.
  if (result.exitCode === 1) return { output: "" };
  const text = result.stdout.trim();
  if (file.implicit || text === "" || /Cannot stat .*No such file or directory/s.test(text)) return { output: "" };
  return { output: "", problem: `${file.path}: ${text.split(/\r?\n/)[0]}` };
}

// Same rules as `unbracketHost` in ssh.ts, kept local because ssh.ts imports this
// module (importing back would make a cycle).
const unbracket = (host: string): string =>
  host.length > 2 && host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;

// The non-alias spellings (knownHostsSpellings). Callers have validated `host`; one that
// still has no lookup name keeps its bare text, for wording only.
function knownHostsLookupTargets(host: string, port: number): string[] {
  const spellings = knownHostsSpellings(host, port);
  if (spellings.length > 0) return spellings;
  const bare = unbracket(host);
  return port !== 22 ? [`[${bare}]:${port}`, bare] : [bare];
}

/** The entry spelling `ssh-keygen -R` must be given for this host and port. */
function knownHostsEntryName(host: string, port: number): string {
  return knownHostsLookupTargets(host, port)[0];
}

/**
 * A runnable `ssh-keyscan` line that pins this host AND port. Callers pass the
 * RESOLVED hostname, never an ssh_config alias: ssh-keyscan does not read
 * ssh_config, and without `-p` it scans port 22. The host goes in bare, because
 * ssh-keyscan and `ssh-keygen -R` share `-F`'s bracket sensitivity.
 *
 * `file` is the first UserKnownHostsFile ssh -G named (knownHostsFileTarget): the line
 * appends there, so a host configured with another file is not told to pin into a
 * ~/.ssh/known_hosts that neither OpenSSH nor the verifier reads for it. The default
 * file keeps the exact old text.
 */
export function keyscanCommand(
  host: string,
  port = 22,
  platform: NodeJS.Platform = process.platform,
  file?: KnownHostsFile | null,
): string {
  if (file === null) return NO_USER_KNOWN_HOSTS_FILE_ADVICE;
  const scan = keyscanShellCommand(host, port, platform, file);
  return platform === "win32" ? `${knownHostsFixHint(host, port)}, or in PowerShell: ${scan}` : scan;
}

/**
 * The remedy for a CHANGED host key: drop the stale entry, then pin the current key.
 * On win32 the tool comes first, and the shell fallback joins the two steps with `;`
 * because Windows PowerShell 5.1 has no `&&`. `file` as in keyscanCommand: both steps
 * work on it (`ssh-keygen -R ... -f <file>`); the default file keeps the old text.
 */
export function replaceHostKeyCommand(
  host: string,
  port = 22,
  platform: NodeJS.Platform = process.platform,
  file?: KnownHostsFile | null,
  removeFrom?: readonly KnownHostsFile[],
): string {
  if (file === null) return NO_USER_KNOWN_HOSTS_FILE_ADVICE;
  const { user, global } = removeEntrySteps(knownHostsEntryName(host, port), platform, file, removeFrom);
  const scan = keyscanShellCommand(host, port, platform, file);
  const chain = user === "" ? scan : `${user}${platform === "win32" ? "; " : " && "}${scan}`;
  const replace =
    platform === "win32"
      ? `${knownHostsFixHint(host, port)} (it removes the stale key and pins the current one), or in PowerShell: ${chain}`
      : chain;
  return withSystemWideStep(replace, global, platform);
}

/**
 * `ssh-keygen -R` of this host and port's entry. `removeFrom` is the file(s) the stale
 * entry was FOUND in (staleEntryFiles) -- one `-R` per file, as the verifier names each
 * entry's own file -- since `-R -f <first file>` leaves an entry in a later
 * UserKnownHostsFile (or a global file) in place. Empty or absent: `file`, the first
 * UserKnownHostsFile (no `-f` for the default one).
 */
export function removeHostKeyCommand(
  host: string,
  port = 22,
  platform: NodeJS.Platform = process.platform,
  file?: KnownHostsFile | null,
  removeFrom?: readonly KnownHostsFile[],
): string {
  if (file === null) return NO_USER_KNOWN_HOSTS_FILE_ADVICE;
  const { user, global } = removeEntrySteps(knownHostsEntryName(host, port), platform, file, removeFrom);
  if (user !== "") return withSystemWideStep(user, global, platform);
  return `${global} (a system-wide known_hosts file: run it ${systemWideHow(platform)})`;
}

// The `ssh-keygen -R "<entry>"` steps for removeHostKeyCommand, replaceHostKeyCommand and
// replaceHostKeyAliasCommand: one per removeFrom file (deduped by its text, so the
// implicit default and ssh -G's spelling of it collapse), joined the way the platform's
// shell runs them in order (PowerShell 5.1 has no `&&`). A GlobalKnownHostsFile's steps
// come back SEPARATELY (`sudo`-prefixed off Windows): editing one needs root, and chained
// into the user steps with `&&` a permission failure there would skip the re-pin too.
// That pin is the working fix on its own -- OpenSSH (and the verifier) accept a match
// from any file -- so the global removal is a privileged follow-up, not a precondition.
// `user` is "" when the stale entry is only in a global file.
export function removeEntrySteps(
  entry: string,
  platform: NodeJS.Platform,
  file: KnownHostsFile | undefined,
  removeFrom: readonly KnownHostsFile[] | undefined,
): { user: string; global: string } {
  const targets = removeFrom !== undefined && removeFrom.length > 0 ? removeFrom : [file];
  const sep = platform === "win32" ? "; " : " && ";
  const steps = (files: Array<KnownHostsFile | undefined>, prefix: string) =>
    [...new Set(files.map((f) => `${prefix}ssh-keygen -R "${entry}"${knownHostsFileFlag(f, platform)}`))].join(sep);
  return {
    user: steps(
      targets.filter((f) => f?.global !== true),
      "",
    ),
    global: steps(
      targets.filter((f) => f?.global === true),
      platform === "win32" ? "" : "sudo ",
    ),
  };
}

function systemWideHow(platform: NodeJS.Platform): string {
  return platform === "win32" ? "from an elevated PowerShell" : "as root";
}

// `cmd`, then removeEntrySteps' privileged global steps as a separate follow-up.
function withSystemWideStep(cmd: string, global: string, platform: NodeJS.Platform): string {
  if (global === "") return cmd;
  return `${cmd} -- then, ${systemWideHow(platform)}, retire the stale key from the system-wide known_hosts file too: ${global}`;
}

/**
 * Every known_hosts file (user, then global) that holds `entry` -- a knownHostsSpellings
 * spelling: `[host]:port`, a bare host, or a HostKeyAlias -- for the changed-key advice
 * to remove it from (removeHostKeyCommand's removeFrom). Empty when `files` is unknown
 * (no usable ssh -G: the advice keeps its default-file text) or nothing matched (the
 * advice falls back to the first UserKnownHostsFile). Unlike knownHostsFind it does not
 * stop at the first hit: a stale line left in any file still fails the check.
 */
export async function staleEntryFiles(entry: string, files: KnownHostsFiles | undefined): Promise<KnownHostsFile[]> {
  if (files === undefined) return [];
  const found: KnownHostsFile[] = [];
  for (const file of knownHostsFileList(files)) {
    if (!knownHostsFileMayExist(file)) continue;
    const { output } = interpretKnownHostsLookup(
      file,
      await runArgsAsync("ssh-keygen", knownHostsLookupArgs(entry, file)),
    );
    if (output.trim() !== "") found.push(file);
  }
  return found;
}

// The ssh_known_hosts_fix tool does the scan-and-append in-process, so it has no shell
// encoding to get wrong; on Windows it is the first thing to suggest. The port is
// always given: the tool resolves an omitted one through ssh_config, and the host here
// is already the resolved name, whose config may say something else.
function knownHostsFixHint(host: string, port: number): string {
  return `run ssh_known_hosts_fix with host "${knownHostsLookupName(host) ?? unbracket(host)}" and port ${port}`;
}

/**
 * Pinning a host whose ssh_config sets HostKeyAlias. `ssh-keyscan -H <alias>` cannot
 * work: the alias is a known_hosts label, not something DNS resolves, and ssh-keyscan
 * does not read ssh_config. So scan the real HostName and port, and rewrite each line's
 * host field to the alias -- the name OpenSSH (and ssh_exec) look it up under, bare
 * whatever the port. Not hashed: `-H` would hash the scanned name, not the alias.
 * `callerHost` (the name the caller used, whose `ssh -G` carries the alias) leads the
 * win32 line with ssh_known_hosts_fix, which records the key under the alias itself.
 *
 * `file` is the first UserKnownHostsFile ssh -G named: the file OpenSSH (and
 * ssh_known_hosts_fix) write, so the advice appends there rather than to a default
 * ~/.ssh/known_hosts that a configured host may never read. The alias is escaped for
 * the replacement it is pasted into (sed's `\ / &` inside a single-quoted shell word;
 * PowerShell's `$` and `'`): an alias such as `[ex.com]:2222` is ordinary, and
 * knownHostsAliasName lets through others that would break the line.
 */
export function hostKeyAliasPinCommand(
  alias: string,
  host: string,
  port = 22,
  callerHost?: string,
  platform: NodeJS.Platform = process.platform,
  file?: KnownHostsFile | null,
): string {
  if (file === null) return NO_USER_KNOWN_HOSTS_FILE_ADVICE;
  const portFlag = port !== 22 ? ` -p ${port}` : "";
  const scan = `ssh-keyscan${portFlag} "${knownHostsLookupName(host) ?? unbracket(host)}"`;
  const configured = knownHostsFileTarget(file, platform);
  if (platform !== "win32") {
    const sedAlias = alias.replace(/[\\/&]/g, "\\$&").replace(/'/g, "'\\''");
    return `${scan} | sed 's/^[^ ]*/${sedAlias}/' >> ${configured ?? "~/.ssh/known_hosts"}`;
  }
  const psAlias = alias.replace(/\$/g, "$$$$").replace(/'/g, "''");
  const shell = `${scan} | ForEach-Object { $_ -replace '^\\S+', '${psAlias}' } | Out-File -Append -Encoding ascii ${configured ?? '"$env:USERPROFILE\\.ssh\\known_hosts"'}`;
  return callerHost ? `run ssh_known_hosts_fix with host "${callerHost}", or in PowerShell: ${shell}` : shell;
}

/** The changed-key remedy under a HostKeyAlias: drop the alias entry, then re-pin it. */
export function replaceHostKeyAliasCommand(
  alias: string,
  host: string,
  port = 22,
  callerHost?: string,
  platform: NodeJS.Platform = process.platform,
  file?: KnownHostsFile | null,
  removeFrom?: readonly KnownHostsFile[],
): string {
  if (file === null) return NO_USER_KNOWN_HOSTS_FILE_ADVICE;
  const { user, global } = removeEntrySteps(alias, platform, file, removeFrom);
  const pin = hostKeyAliasPinCommand(alias, host, port, undefined, platform, file);
  const chain = user === "" ? pin : `${user}${platform === "win32" ? "; " : " && "}${pin}`;
  if (platform !== "win32") return withSystemWideStep(chain, global, platform);
  const tool = callerHost ? `run ssh_known_hosts_fix with host "${callerHost}" (it replaces the alias entry), or ` : "";
  return withSystemWideStep(`${tool}in PowerShell: ${chain}`, global, platform);
}

/**
 * How to pin the host a ScanTarget describes: under its HostKeyAlias when it has one
 * (hostKeyAliasPinCommand), else keyscanCommand of its HostName and port.
 */
export function pinHostKeyCommand(target: ScanTarget, callerHost?: string): string {
  return target.hostKeyAlias !== undefined
    ? hostKeyAliasPinCommand(
        target.hostKeyAlias,
        target.host,
        target.port,
        callerHost,
        undefined,
        firstUserKnownHostsFile(target.knownHostsFiles),
      )
    : keyscanCommand(target.host, target.port, undefined, firstUserKnownHostsFile(target.knownHostsFiles));
}

// The shell half. POSIX appends with `>>` to `~/.ssh/known_hosts` (or `file`). Windows cannot use
// that line: Windows PowerShell 5.1's `>>` writes UTF-16LE, which OpenSSH cannot read
// back (the appended entry is invisible, and a mixed-encoding file can hide the ones
// after it), and cmd.exe never expands `~`. `Out-File -Encoding ascii` writes the
// keyscan lines byte-for-byte (with CRLF endings): measured on
// OpenSSH_for_Windows_9.5p2, a known_hosts written this way verified github.com under
// StrictHostKeyChecking=yes. ssh-keyscan output is base64 and ASCII hostnames (or
// hashed with -H), so `ascii` loses nothing.
function keyscanShellCommand(
  host: string,
  port: number,
  platform: NodeJS.Platform,
  file: KnownHostsFile | undefined,
): string {
  const portFlag = port !== 22 ? ` -p ${port}` : "";
  const scan = `ssh-keyscan -H${portFlag} "${knownHostsLookupName(host) ?? unbracket(host)}"`;
  const configured = knownHostsFileTarget(file, platform);
  return platform === "win32"
    ? `${scan} | Out-File -Append -Encoding ascii ${configured ?? '"$env:USERPROFILE\\.ssh\\known_hosts"'}`
    : `${scan} >> ${configured ?? "~/.ssh/known_hosts"}`;
}

// What happens to a host that is not pinned, stated the way this server actually
// behaves: trust-always (accepted unverified, never saved), or refused in strict mode.
// There is no interactive prompt anywhere in this server.
const UNPINNED_BEHAVIOUR =
  "ssh-mcp accepts an unpinned host's key unverified on every connection (it is never saved), or refuses it when SSH_MCP_STRICT_HOSTKEYS=1";

/**
 * Looks `target` (one knownHostsSpellings spelling) up in every file that may exist and
 * returns the first file holding an entry, if any. `problems` collects files that could
 * not be read. Defaults to OpenSSH's default files, whose first lookup is the bare
 * `ssh-keygen -F <target>` this used to be.
 */
// Sequential on purpose (each lookup is awaited, so nothing blocks): it stops at the
// first file with an entry, and `problems` names only the files read before that one,
// exactly as before the lookups went async.
async function knownHostsFind(
  target: string,
  files: KnownHostsFiles = defaultKnownHostsFiles(),
  problems?: string[],
): Promise<KnownHostsFile | undefined> {
  for (const file of knownHostsFileList(files)) {
    if (!knownHostsFileMayExist(file)) continue;
    const { output, problem } = interpretKnownHostsLookup(
      file,
      await runArgsAsync("ssh-keygen", knownHostsLookupArgs(target, file)),
    );
    if (problem && problems && !problems.includes(problem)) problems.push(problem);
    if (output.trim() !== "") return file;
  }
  return undefined;
}

/** Whether `target` has an entry in any of the known_hosts files. */
async function knownHostsHas(target: string, files?: KnownHostsFiles): Promise<boolean> {
  return (await knownHostsFind(target, files)) !== undefined;
}

/**
 * Explains a strict-mode probe refusal (host-key-unknown) on a non-22 port when the
 * host IS pinned, but only by its bare (port-22) entry. OpenSSH's strict checking
 * looks up only `[host]:port` and refuses that host, while ssh_exec's verifier
 * accepts it if the key matches the port-22 entry. Returns null when that is not the
 * situation (port 22, or no bare entry), so callers keep their "not in known_hosts"
 * wording. Callers have validated `host`.
 */
export async function portPinnedOnlyAt22Note(
  host: string,
  port: number,
  output = "",
  files?: KnownHostsFiles,
): Promise<string | null> {
  if (port === 22) return null;
  if (!refusalNamesEntry(output, knownHostsEntryName(host, port))) return null;
  const bare = knownHostsLookupTargets(host, port)[1];
  if (bare === undefined || !(await knownHostsHas(bare, files))) return null;
  return `${host} is pinned in known_hosts only for port 22 (its bare "${bare}" entry), not for port ${port}. With SSH_MCP_STRICT_HOSTKEYS on, OpenSSH's strict checking looks up only "${knownHostsEntryName(host, port)}" and refuses it; ssh_exec accepts it only if the key matches the port-22 entry. To pin port ${port}: ${keyscanCommand(host, port, undefined, firstUserKnownHostsFile(files))}`;
}

/**
 * Explains a strict-mode probe refusal (host-key-unknown) of an ssh_config alias whose
 * key is recorded under the ALIAS but not under its HostName -- what
 * ssh_known_hosts_fix wrote before it resolved aliases. buildHostVerifier (ssh.ts)
 * checks the union of both names, so ssh_exec and checkKnownHosts accept it, while
 * OpenSSH looks up only the HostName and refuses; "not in known_hosts" contradicted
 * the other two. Null when ssh_config does not rename the host, the alias has no entry
 * for this port, the HostName HAS one (then the refusal cannot be about it), or the
 * refusal names some other host: a ProxyJump hop (the probe's -F file makes hops
 * strict too) or a HostKeyAlias, which OpenSSH looks up INSTEAD of the HostName, so
 * keyscan advice for the HostName would not clear it. Callers have validated both names.
 */
export async function aliasOnlyPinNote(
  alias: string,
  resolvedHost: string,
  port: number,
  output = "",
  files?: KnownHostsFiles,
): Promise<string | null> {
  if (unbracket(alias).toLowerCase() === unbracket(resolvedHost).toLowerCase()) return null;
  const hostEntry = knownHostsEntryName(resolvedHost, port);
  if (!refusalNamesEntry(output, hostEntry)) return null;
  const aliasEntry = knownHostsEntryName(alias, port);
  if (!(await knownHostsHas(aliasEntry, files)) || (await knownHostsHas(hostEntry, files))) return null;
  return `${alias} is pinned under the alias only; OpenSSH looks up the HostName, "${hostEntry}", not "${aliasEntry}", so with SSH_MCP_STRICT_HOSTKEYS on its strict checking refuses it, while ssh_exec accepts a key that matches the alias entry. To pin the HostName: ${keyscanCommand(resolvedHost, port, undefined, firstUserKnownHostsFile(files))}`;
}

/**
 * The known_hosts name a strict-mode refusal is about: OpenSSH's "No <type> host key is
 * known for <name> and you have requested strict checking." `<name>` is what it looked
 * up -- the HostName, or HostKeyAlias when set, `[name]:port` off port 22 -- and on a
 * ProxyJump connection it may be a HOP's. Undefined when the output carries no such line.
 */
export function strictRefusedName(output: string): string | undefined {
  return /No \S+ host key is known for (\S+) and /.exec(output)?.[1];
}

// True unless the refusal line names a DIFFERENT entry than `entry`. An output with no
// parseable line (an older wording, a caller without output) keeps the old behaviour,
// so only a positive mismatch suppresses a note.
function refusalNamesEntry(output: string, entry: string): boolean {
  const refused = strictRefusedName(output);
  return refused === undefined || refused.toLowerCase() === entry.toLowerCase();
}

/**
 * For a host-key-unknown probe whose refusal names a host other than the target's own
 * entry -- an unpinned ProxyJump hop, or a HostKeyAlias -- the line that says so. The
 * generic "<target> is not in known_hosts" plus keyscan of the target was false there:
 * the target may well be pinned, and pinning it again does not clear the refusal.
 * Null when the refusal is about the target's HostName entry (or cannot be read).
 *
 * `hostKeyAlias` is the TARGET's own HostKeyAlias (ScanTarget.hostKeyAlias), when it has
 * one. Then that alias IS the target's entry: a refusal naming it gets its own note
 * (scan the HostName, record under the alias -- ssh-keyscan cannot resolve an alias),
 * where the generic wording called it "a ProxyJump hop, or the HostKeyAlias" and
 * pointed at ssh-keyscan of the alias. `file` is the target's first UserKnownHostsFile,
 * where that pin advice appends (hostKeyAliasPinCommand).
 */
export function otherHostRefusalNote(
  host: string,
  resolvedHost: string,
  port: number,
  output: string,
  hostKeyAlias?: string,
  file?: KnownHostsFile | null,
): string | null {
  const refused = strictRefusedName(output);
  if (refused === undefined) return null;
  if (hostKeyAlias !== undefined && refused.toLowerCase() === hostKeyAlias.toLowerCase()) {
    return `Strict host-key checking (SSH_MCP_STRICT_HOSTKEYS) refused "${refused}", ${host}'s own HostKeyAlias: OpenSSH (and ssh_exec) look ${host} up in known_hosts under that name only, whatever the port, and it has no entry there -- an entry under the HostName does not count. To pin it: ${hostKeyAliasPinCommand(hostKeyAlias, resolvedHost, port, host, undefined, file)}`;
  }
  if (refused.toLowerCase() === knownHostsEntryName(resolvedHost, port).toLowerCase()) return null;
  return `Strict host-key checking (SSH_MCP_STRICT_HOSTKEYS) refused "${refused}", which has no known_hosts entry, on the way to ${host}: a ProxyJump hop, or the HostKeyAlias OpenSSH looks up instead of the HostName. Pin "${refused}" (ssh_known_hosts_fix with that host, or ssh-keyscan against the host it names) and retry.`;
}

/** The name a changed-key refusal is about, split for the replace commands. */
export interface ChangedHostKey {
  /** As OpenSSH printed it: `name`, or `[name]:port` off port 22. */
  name: string;
  /** Command-ready host: the name unbracketed, an IPv6 literal re-bracketed. */
  host: string;
  port: number;
  /** `FILE:LINE` from "Offending <type> key in FILE:LINE", when printed. */
  offending?: string;
}

/**
 * Parses OpenSSH's refusal of a CHANGED key: "Host key for <name> has changed and you
 * have requested strict checking." -- printed under both StrictHostKeyChecking=yes and
 * accept-new (measured on OpenSSH_10.6p2 and OpenSSH_for_Windows_9.5p2, identical
 * lines), after the banner's "Offending ED25519 key in FILE:LINE". `<name>` is what
 * OpenSSH looked up: `[HostName]:port` off port 22, or the HostKeyAlias, which it prints
 * BARE whatever the port. On a ProxyJump connection it is the HOP's when the hop's key
 * is the one that changed. Undefined with no such line, or a name that is not safe to
 * put in a command (it is pasted into ssh-keygen / ssh-keyscan advice).
 */
export function changedHostKey(output: string): ChangedHostKey | undefined {
  const name = /Host key for (\S+) has changed and you have requested strict checking/.exec(output)?.[1];
  if (name === undefined) return undefined;
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(name);
  const bare = bracketed ? bracketed[1] : name;
  const port = bracketed ? Number(bracketed[2]) : 22;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  const host = isIP(bare) === 6 ? `[${bare}]` : bare;
  if (!isValidHostname(host)) return undefined;
  const offending = /^Offending \S+ key in (.+:\d+)\s*$/m.exec(output)?.[1];
  return { name, host, port, ...(offending ? { offending } : {}) };
}

/**
 * The changed-key refusal when it names a host other than the target's own known_hosts
 * entry -- a ProxyJump hop, or a HostKeyAlias -- else undefined (about the target, or
 * unreadable: callers keep their target advice). The counterpart of strictRefusedName /
 * otherHostRefusalNote for a key that is pinned but different.
 */
export function otherHostKeyChange(
  resolvedHost: string,
  port: number,
  output: string,
  hostKeyAlias?: string,
): ChangedHostKey | undefined {
  const changed = changedHostKey(output);
  if (changed === undefined) return undefined;
  // With a HostKeyAlias the alias is the target's entry, and its HostName spelling is not.
  const own = hostKeyAlias ?? knownHostsEntryName(resolvedHost, port);
  return changed.name.toLowerCase() === own.toLowerCase() ? undefined : changed;
}

/**
 * For a host-key-mismatch probe whose refusal names a host other than the target's own
 * entry, the message that says so, with that host's own port and replace command.
 * Replacing the target's key, the old advice, left the stale entry that actually failed
 * in place. Null when the refusal is about the target (or cannot be read). Shared by
 * diagnose()'s connectivity check, ssh_test and ssh_git_check.
 *
 * `file` is the TARGET's first UserKnownHostsFile, which the replace command pins into.
 * A hop's own ssh_config could name another; the target's is the best file in hand (a
 * `Host *` UserKnownHostsFile, the usual way to set one, covers both). `removeFrom` is
 * the file(s) the stale entry is in (staleKeyFiles), which the removal names.
 */
export function otherHostKeyChangeNote(
  host: string,
  resolvedHost: string,
  port: number,
  output: string,
  platform: NodeJS.Platform = process.platform,
  hostKeyAlias?: string,
  file?: KnownHostsFile | null,
  removeFrom?: readonly KnownHostsFile[],
): string | null {
  const changed = otherHostKeyChange(resolvedHost, port, output, hostKeyAlias);
  if (changed === undefined) return null;
  const where = changed.offending ? ` (offending entry: ${changed.offending})` : "";
  const own = hostKeyAlias ?? knownHostsEntryName(resolvedHost, port);
  const caveat = hostKeyAliasCaveat(changed);
  const aliasCaveat = caveat === "" ? "" : ` ${caveat}`;
  // Said about the entry the target IS looked up under ("own"), not "the target's own
  // entry" in general: without the target's HostKeyAlias in hand, the changed name may
  // be exactly that alias, and calling it "not ${host}'s own entry" misdescribed it.
  const whose =
    hostKeyAlias !== undefined
      ? `it belongs to a ProxyJump hop (that hop's HostName or its own HostKeyAlias)`
      : `it is a ProxyJump hop's, or a HostKeyAlias OpenSSH looks up instead of the HostName`;
  return `Host key verification failed for "${changed.name}" on the way to ${host}: the key it presented does not match the one pinned in known_hosts${where} (the key changed, or something is intercepting the connection). "${changed.name}" is not the entry ${host} is looked up under ("${own}"): ${whose}, so replacing "${own}" would not clear it. Nothing was written to known_hosts.${aliasCaveat} If the change is expected: ${replaceHostKeyCommand(changed.host, changed.port, platform, file, removeFrom)}`;
}

/**
 * A bare changed-key name may be a HostKeyAlias (a hop's, or -- when the caller did not
 * say -- the target's), which ssh-keyscan cannot resolve: the sentence that says so, for
 * every piece of advice that scans that name. "" for a `[host]:port` name, which no
 * HostKeyAlias is printed as.
 */
export function hostKeyAliasCaveat(changed: ChangedHostKey): string {
  return changed.name.startsWith("[")
    ? ""
    : `If "${changed.name}" is a HostKeyAlias rather than a reachable host, remove it with ssh-keygen -R "${changed.name}" and record the real host's current key under that name instead.`;
}

/**
 * The files holding the entry a changed-key refusal is about (staleEntryFiles): the
 * name it names when that is not the target's own entry (otherHostKeyChange: a
 * ProxyJump hop), else the target's own -- its HostKeyAlias, or `[HostName]:port`.
 * Looked up in the target's files, the ones the advice works on. Shared by diagnose()'s
 * connectivity check and suggestions, ssh_test and ssh_git_check, so the removal they
 * print names the file the stale line is actually in.
 */
export async function staleKeyFiles(
  resolvedHost: string,
  port: number,
  output: string,
  hostKeyAlias: string | undefined,
  files: KnownHostsFiles | undefined,
): Promise<KnownHostsFile[]> {
  if (files === undefined) return [];
  const other = otherHostKeyChange(resolvedHost, port, output, hostKeyAlias);
  const entry =
    other !== undefined
      ? knownHostsEntryName(other.host, other.port)
      : hostKeyAlias !== undefined
        ? knownHostsAliasName(hostKeyAlias)
        : knownHostsEntryName(resolvedHost, port);
  return entry === null ? [] : staleEntryFiles(entry, files);
}

/** Where checkKnownHosts looks: the target's files and HostKeyAlias (a ScanTarget's). */
export interface KnownHostsSources {
  /** The files to consult; defaults to OpenSSH's defaults (defaultKnownHostsFiles). */
  files?: KnownHostsFiles;
  /** The target's HostKeyAlias: when set, the ONE name looked up (knownHostsSpellings). */
  hostKeyAlias?: string;
  /** The name the caller used, for wording and the ssh_known_hosts_fix hint. */
  callerHost?: string;
}

/**
 * `aliases` are further names the connection verifier also looks the host up under --
 * in practice the caller's ssh_config alias when `host` is its resolved HostName.
 * buildHostVerifier (ssh.ts) checks the UNION of the alias and the resolved name, so an
 * entry recorded under `web` (what ssh_known_hosts_fix wrote before it resolved aliases)
 * verifies ssh_exec, and reporting it "not in known_hosts" contradicted that. Each name
 * gets the same port rules: on a non-22 port only its `[name]:port` entry is a pass.
 *
 * `sources` makes this the verifier's twin: the same files (every UserKnownHostsFile and
 * GlobalKnownHostsFile `ssh -G` named), and with a HostKeyAlias only the alias, exactly
 * as buildHostVerifier decides. An internationalized host is looked up by its punycode.
 */
export async function checkKnownHosts(
  host: string,
  port = 22,
  aliases: readonly string[] = [],
  sources: KnownHostsSources = {},
): Promise<DiagnosticResult> {
  const usable = (h: string) => isValidHostname(h) || isInternationalHostname(h);
  if (!usable(host)) {
    return { status: "error", message: `Invalid hostname: "${host}"` };
  }
  const names = [host, ...aliases.filter((a) => a !== host && usable(a))];
  const files = sources.files ?? defaultKnownHostsFiles();
  const list = knownHostsFileList(files);

  const quote = (name: string) => (port !== 22 ? `"${name}" (port ${port})` : `"${name}"`);
  const quoted = quote(host);

  // An unusable HostKeyAlias is checked BEFORE the no-files warning: the verifier fails
  // closed on it (buildHostVerifier, ssh.ts) whether or not any known_hosts file exists,
  // so this is an error, not the unpinned warning: no connection to the host can succeed.
  if (sources.hostKeyAlias !== undefined && knownHostsSpellings(host, port, sources.hostKeyAlias).length === 0) {
    const who = sources.callerHost ?? host;
    return {
      status: "error",
      message: `${who}'s HostKeyAlias "${sources.hostKeyAlias}" cannot be looked up in known_hosts (it must be one word of printable ASCII, not starting with - # @ | or !, with no comma), so ssh-mcp refuses every connection to ${who} rather than treat a possibly pinned host as unpinned. Fix the HostKeyAlias in ssh_config.`,
    };
  }

  if (!list.some((f) => existsSync(f.path))) {
    const where =
      list.length > 0
        ? ` (looked for ${list.map((f) => f.path).join(", ")})`
        : " (ssh_config sets UserKnownHostsFile and GlobalKnownHostsFile to none)";
    return {
      status: "warning",
      message: `known_hosts does not exist${where}, so no host is pinned: ${UNPINNED_BEHAVIOUR}.`,
    };
  }

  // A file that could not be read pins nothing; say so beside whatever the answer is.
  const problems: string[] = [];
  const done = (r: DiagnosticResult): DiagnosticResult =>
    problems.length > 0 ? { ...r, message: `${r.message} Could not read: ${problems.join("; ")}.` } : r;

  const alias = sources.hostKeyAlias;
  if (alias !== undefined) {
    const who = sources.callerHost ?? host;
    const [spelling] = knownHostsSpellings(host, port, alias);
    if (spelling !== undefined && (await knownHostsFind(spelling, files, problems))) {
      return done({ status: "ok", message: `Host "${alias}" (the HostKeyAlias for ${who}) found in known_hosts` });
    }
    return done({
      status: "warning",
      message: `${who}'s HostKeyAlias "${alias}" is not in known_hosts. OpenSSH and ssh-mcp look ${who} up under that name only, whatever the port, so an entry under its HostName does not count. ${UNPINNED_BEHAVIOUR}. To pin it: ${hostKeyAliasPinCommand(alias, host, port, sources.callerHost, undefined, firstUserKnownHostsFile(files))}`,
    });
  }

  // Only the entry for THIS port is a pass. On a non-22 port the bare (port-22) entry
  // is still looked up, because the connection verifier (buildHostVerifier, ssh.ts)
  // consults it -- but only to ACCEPT a matching key; it never rejects a different
  // one there, so a host pinned only bare is still unverified on this port. Reporting
  // that as "found" showed PASS for a host a MITM on :port gets through. Across files
  // the rule is the same: a `[name]:port` line in ANY file decides.
  for (const name of names) {
    const [portTarget] = knownHostsLookupTargets(name, port);
    if (await knownHostsFind(portTarget, files, problems)) {
      return done({ status: "ok", message: `Host ${quote(name)} found in known_hosts` });
    }
  }
  for (const name of names) {
    const [, bareTarget] = knownHostsLookupTargets(name, port);
    if (bareTarget !== undefined && (await knownHostsFind(bareTarget, files, problems))) {
      return done({
        status: "warning",
        message: `Host ${quote(name)} is pinned in known_hosts only for port 22 (its bare "${bareTarget}" entry), not for port ${port}. That entry can accept but never reject a key on port ${port}, so a different key there is accepted unverified (or refused when SSH_MCP_STRICT_HOSTKEYS=1). To pin port ${port}: ${keyscanCommand(host, port, undefined, firstUserKnownHostsFile(files))}`,
      });
    }
  }

  return done({
    status: "warning",
    message: `Host ${quoted} is not in known_hosts. ${UNPINNED_BEHAVIOUR}. To pin it: ${keyscanCommand(host, port, undefined, firstUserKnownHostsFile(files))}`,
  });
}

// Why a probe outcome is a named union rather than a message string: two callers
// need the SAME classification with DIFFERENT wording -- `checkConnectivity` below
// returns a DiagnosticResult for the diagnose() report, and `testConnection` in
// env.ts returns a {status, message} for the ssh_test tool and adds elapsed-ms
// timing. Splitting "what happened" from "how we phrase it" lets both share the
// probe without either one's operator-facing strings changing.
export type SshProbeOutcome =
  | "ok"
  | "permission-denied"
  | "connection-refused"
  | "timed-out"
  | "host-key-mismatch"
  | "host-key-unknown"
  | "dns-failure"
  | "unknown";

export interface SshProbeResult {
  outcome: SshProbeOutcome;
  /** Combined stdout+stderr from ssh, for the fall-through "unknown" message. */
  output: string;
  /** Wall time of the ssh invocation. Only `testConnection` surfaces this. */
  elapsedMs: number;
  /** A caveat every caller appends to its message (an unisolated ProxyJump hop). */
  note?: string;
}

// Classifies the output of the `echo SSH_OK` probe below (and checkGitSsh's
// failures in env.ts). Ordering is significant: success, then host-key failure,
// then auth failure, refused, timeout, DNS.
//
// Host-key failure comes BEFORE "Permission denied" because OpenSSH can print both:
// when a changed key is tolerated (StrictHostKeyChecking=no) it prints the
// "REMOTE HOST IDENTIFICATION HAS CHANGED" banner and carries on to pubkey auth,
// which then fails -- measured on OpenSSH_10.6p1 with a wrong key pinned for
// github.com. Checked after "Permission denied", a changed key read as an auth
// problem. The probe now refuses a changed key outright (accept-new), which prints
// "Host key verification failed."; the banner test still catches any caller or
// build that tolerates the change.
//
// One deliberate consolidation: `checkConnectivity` used to test for the narrower
// "Could not resolve hostname" while `testConnection` tested for "Could not
// resolve". The broader form is used here. OpenSSH's only client-side spelling is
// `Could not resolve hostname <h>: ...`, so this is the same set in practice and
// the broader form degrades more gracefully if that wording ever changes.
export function classifySshProbe(ok: boolean, output: string): SshProbeOutcome {
  if (ok && output.includes("SSH_OK")) return "ok";
  // Strict mode's refusal of an UNPINNED host prints "No <type> host key is known for
  // <h> and you have requested strict checking." followed by the same "Host key
  // verification failed." line a changed key ends with, so it is told apart first.
  // Not on "requested strict checking" alone: accept-new's refusal of a CHANGED key
  // says "Host key for <h> has changed and you have requested strict checking."
  if (/No \S+ host key is known for /.test(output)) return "host-key-unknown";
  if (output.includes("REMOTE HOST IDENTIFICATION HAS CHANGED") || output.includes("Host key verification failed")) {
    return "host-key-mismatch";
  }
  if (output.includes("Permission denied")) return "permission-denied";
  if (output.includes("Connection refused")) return "connection-refused";
  if (output.includes("timed out")) return "timed-out";
  if (output.includes("Could not resolve")) return "dns-failure";
  return "unknown";
}

/**
 * Strict host-key mode: reject a host with no known_hosts entry instead of trusting it.
 *
 * Two names, one switch. SSH_MCP_STRICT_HOSTKEYS is the documented one.
 * SSH_MCP_STRICT_HOST_KEY is the original name and keeps working, but it is
 * credential-shaped -- `KEY` is a whole underscore segment -- so Yaw MCP's doctor
 * listed `SSH_MCP_STRICT_HOST_KEY=1` as a plaintext secret and suggested moving it
 * into the vault. `HOSTKEYS` is not a credential segment, so the new name is not
 * flagged. Either one turns strict mode on.
 *
 * Both are read the way Yaw MCP reads an opt-in: trimmed, case-insensitive `1` or
 * `true`. Only the exact string "1" used to count, so `=true` silently left strict
 * mode OFF -- the unsafe direction for a security switch.
 */
export function isStrictHostKeyMode(env: NodeJS.ProcessEnv = process.env): boolean {
  const on = (v: string | undefined) => {
    const t = (v ?? "").trim().toLowerCase();
    return t === "1" || t === "true";
  };
  return on(env.SSH_MCP_STRICT_HOSTKEYS) || on(env.SSH_MCP_STRICT_HOST_KEY);
}

// The probe's known_hosts files. A LIST: ssh reads every file in it to verify a key
// but writes a newly accepted key only to the FIRST, which is the null device -- so
// the probe still sees the operator's pins (and so can report a changed key) while
// being unable to add one. `/dev/null`, not `NUL`, on every platform: measured on
// Windows, Git for Windows' OpenSSH_10.6p1 (MSYS) treats `NUL` as a relative file
// name and created a file called NUL in its cwd holding the accepted key, while both
// it and Windows' OpenSSH_for_Windows_9.5p2 map `/dev/null` to the null device (the
// accepted key was discarded, the listed files unchanged). `~` is expanded by ssh
// itself, which sidesteps a home directory containing spaces (the list is
// whitespace-separated). These two files are OpenSSH's own default list, and the probe's
// list only when no `ssh -G` named the host's files (probeKnownHostsFiles).
export const PROBE_PIN_FILES: readonly string[] = ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"];
const PROBE_NULL_DEVICE = "/dev/null";

/** The known_hosts files a probe reads, as ssh_config option words (probeKnownHostsFiles). */
export interface ProbeKnownHosts {
  /** After the null device in UserKnownHostsFile. */
  user: readonly string[];
  /** GlobalKnownHostsFile; empty means the null device. */
  global: readonly string[];
  /** ssh_config sets a KnownHostsCommand for the target: the probe adds `KnownHostsCommand none`. */
  disableCommand?: true;
}

/** No `ssh -G` answer: OpenSSH's default user files, and no global file (the old probe). */
export const PROBE_DEFAULT_KNOWN_HOSTS: ProbeKnownHosts = { user: PROBE_PIN_FILES, global: [] };

/**
 * The files `ssh -G` named for the target (ScanTarget.knownHostsFiles), as the probe's
 * option words -- undefined when none were named, and the probe keeps
 * PROBE_DEFAULT_KNOWN_HOSTS.
 *
 * WHY the probe reads the target's files: the known_hosts advice (keyscanCommand,
 * replaceHostKeyCommand) works on the first UserKnownHostsFile ssh -G names, the file
 * the verifier and ssh_known_hosts_fix use. A probe that read only ~/.ssh/known_hosts{,2}
 * kept refusing after the advice was followed: a changed key in a default file was never
 * removed by `ssh-keygen -R ... -f <custom>`, and under strict mode a key pinned into the
 * custom file was never seen. Reading the same files (user ones still after the null
 * device, which takes every new key; global ones, which ssh never writes) makes the
 * probe agree with ssh_exec. The -F file carries the same list to a ProxyJump hop: a
 * hop's own ssh_config could name others, but the target's are the ones the advice for a
 * hop's changed key works on (otherHostKeyChangeNote), so the two still agree.
 *
 * Spelling: OpenSSH's two default user files stay `~/.ssh/known_hosts{,2}`, exactly as
 * before; anything else is the absolute path with forward slashes (both Windows ssh
 * builds open `C:/...`), double-quoted when it has whitespace (ssh_config splits on it,
 * and quoting works in a -o value as in a file). In a USER file `%` is doubled: ssh
 * tilde- and percent-expands UserKnownHostsFile (ssh.c, its options.user_hostfiles
 * loop) and ssh -G printed the expanded path. GlobalKnownHostsFile gets neither
 * expansion, so a global path keeps its `%` and is never respelled with `~`. A path
 * holding a `"` cannot be quoted in ssh_config, so it is left out (the probe then cannot
 * see that file; a path like that is not a realistic configuration).
 */
export function probeKnownHostsFiles(
  files: KnownHostsFiles | undefined,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): ProbeKnownHosts | undefined {
  if (files === undefined) return undefined;
  const word = (file: KnownHostsFile, user: boolean): string[] => {
    if (user && isDefaultUserKnownHostsFile(file, platform, home)) return ["~/.ssh/known_hosts"];
    if (user && samePath(file.path, join(home, ".ssh", "known_hosts2"), platform)) return ["~/.ssh/known_hosts2"];
    const slashed = platform === "win32" ? file.path.replaceAll("\\", "/") : file.path;
    const path = user ? slashed.replaceAll("%", "%%") : slashed;
    if (path.includes('"')) return [];
    return [/\s/.test(path) ? `"${path}"` : path];
  };
  return {
    user: files.user.flatMap((f) => word(f, true)),
    global: files.global.flatMap((f) => word(f, false)),
    ...(files.command !== undefined ? { disableCommand: true as const } : {}),
  };
}

/** The probe's UserKnownHostsFile list: the null device first (see above), then `pinFiles`. */
function probeUserKnownHosts(pinFiles: readonly string[]): string {
  return [PROBE_NULL_DEVICE, ...pinFiles].join(" ");
}

/**
 * The probe's UserKnownHostsFile value when no `ssh -G` named the target's files
 * (PROBE_DEFAULT_KNOWN_HOSTS): the null device, then ~/.ssh/known_hosts{,2}. With a
 * usable ssh -G -- the normal case -- the probe runs with the null device followed by
 * the target's own UserKnownHostsFile list, and the target's GlobalKnownHostsFile list
 * (read-only; ssh never writes a global file) instead of GlobalKnownHostsFile=/dev/null
 * (probeKnownHostsFiles).
 */
export const PROBE_USER_KNOWN_HOSTS = probeUserKnownHosts(PROBE_PIN_FILES);

/**
 * The probe's ssh options -- the ONE list both renderings come from: the command
 * line's `-o Key=Value` (probeSshArgs) and the generated -F file's `Key Value`
 * (probeConfigText). Exported so a test can pin that neither spells a value itself.
 *
 * Multiplexing is off: OpenSSH tries muxclient() on a live ControlPath BEFORE it
 * connects, so under an operator's `ControlMaster auto` / `ControlPath` the probe's
 * `echo SSH_OK` ran through an existing master -- no key exchange, host-key check or
 * auth -- and reported success for a host every ssh_exec (ssh2 never multiplexes)
 * failed; with no master yet, `ControlPersist` left a backgrounded one behind the probe.
 * VerifyHostKeyDNS and KnownHostsCommand are host-key sources ssh_exec's verifier never
 * reads, so they are off too. `KnownHostsCommand none` only when the target's ssh -G
 * named one (`disableKnownHostsCommand`, ProbeKnownHosts.disableCommand): an ssh older
 * than 8.5 refuses the keyword ("Bad configuration option") and every probe would fail,
 * while ssh -G printing it proves this ssh knows it. All accepted by OpenSSH_10.6p2
 * (MSYS) and OpenSSH_for_Windows_9.5p2, which has no multiplexing but parses them.
 */
export function probeOptions(
  pinFiles: readonly string[],
  strict: boolean,
  globalFiles: readonly string[] = [],
  disableKnownHostsCommand = false,
): Array<[string, string]> {
  return [
    ["ConnectTimeout", "5"],
    ["BatchMode", "yes"],
    ["StrictHostKeyChecking", strict ? "yes" : "accept-new"],
    ["UserKnownHostsFile", probeUserKnownHosts(pinFiles)],
    ["GlobalKnownHostsFile", globalFiles.length > 0 ? globalFiles.join(" ") : PROBE_NULL_DEVICE],
    ["UpdateHostKeys", "no"],
    ["ControlMaster", "no"],
    ["ControlPath", "none"],
    ["ControlPersist", "no"],
    ["VerifyHostKeyDNS", "no"],
    ...(disableKnownHostsCommand ? [["KnownHostsCommand", "none"] as [string, string]] : []),
  ];
}

/**
 * The probe's options as `-o Key=Value` flags, then `-F configFile` when there is one:
 * the part of the argv every known_hosts-isolated ssh run shares (the probe below and
 * checkGitSsh in env.ts).
 */
export function probeIsolationArgs(
  pinFiles: readonly string[],
  strict: boolean,
  configFile?: string,
  globalFiles: readonly string[] = [],
  disableKnownHostsCommand = false,
): string[] {
  return [
    ...probeOptions(pinFiles, strict, globalFiles, disableKnownHostsCommand).flatMap(([k, v]) => ["-o", `${k}=${v}`]),
    ...(configFile !== undefined ? ["-F", configFile] : []),
  ];
}

/**
 * The probe's ssh argv. `pinFiles` / `globalFiles` are the known_hosts files it reads
 * (probeKnownHostsFiles: the target's, or PROBE_DEFAULT_KNOWN_HOSTS); a test passes
 * scratch files to run the real client against them. Everything else -- the null-device-first list, the strict switch -- is the
 * same code path either way. `configFile` is the generated -F file (probeConfigText),
 * when withProbeConfigFile could make one.
 */
export function probeSshArgs(
  host: string,
  port: number | undefined,
  pinFiles: readonly string[] = PROBE_PIN_FILES,
  strict: boolean = isStrictHostKeyMode(),
  configFile?: string,
  globalFiles: readonly string[] = [],
  disableKnownHostsCommand = false,
): string[] {
  return [
    ...probeIsolationArgs(pinFiles, strict, configFile, globalFiles, disableKnownHostsCommand),
    // Only an explicit port. A command-line -p beats ssh_config's Port, so forcing
    // -p 22 when the caller gave none probed :22 for a host ssh_exec dials elsewhere.
    ...(port !== undefined ? ["-p", String(port)] : []),
    "--",
    host,
    "echo",
    "SSH_OK",
  ];
}

// WHY the probe needs a generated -F file on top of its -o flags: ProxyJump. OpenSSH
// runs a jump host as `ssh [-l user] [-p port] [-F config] [-v] [-J rest] -W
// '[%h]:%p' hop` -- command-line -o options are NOT passed to that hop, only a
// command-line -F is (measured on OpenSSH_10.6p2, "Executing proxy command: exec ssh
// -l hopuser -p 1 -F <cfg> -v -W '[127.0.0.2]:1' 127.0.0.1"). So the hop ran with
// the operator's own config, where `StrictHostKeyChecking accept-new` pinned the
// bastion's key into ~/.ssh/known_hosts and a default UpdateHostKeys could rewrite
// it. The generated file opens with the probe's options at top level (before any
// Host line, so they apply to every host) and, since in ssh_config the FIRST value
// obtained wins, they beat anything the operator's files say; then it Includes those
// files, which a -F would otherwise stop ssh reading at all.
//
// How this differs from ssh's normal reading of the two files (OpenSSH readconf.c /
// ssh.c; the -G results checked on OpenSSH_10.6p2 and OpenSSH_for_Windows_9.5p2):
//   - Order is the same (user config, then system config), so Host/Match blocks
//     resolve as before; only the options above them are new.
//   - A -F file is read as a USER config and Include passes that on, so a RELATIVE
//     Include inside the system config resolves against ~/.ssh instead of /etc/ssh
//     (the shipped system configs use absolute paths), and the system file gets the
//     user-file permission check (a root-owned 0644 file passes).
//   - `~/.ssh/config` is spelled with ssh's own `~`, which expands from the same
//     passwd home ssh reads its default from. An Include matching no file is skipped
//     ("matched no files"), so a missing user or system config is fine.
//   - The system path is the platform's usual compiled-in default (probeConfigIncludes);
//     a build with a different SSHDIR (Homebrew, nix) gets /etc/ssh/ssh_config instead.

/** Whether the `ssh` Node would spawn on Windows is an MSYS/Cygwin build, not Windows' own. */
export function windowsSshIsPosixBuild(env: NodeJS.ProcessEnv = process.env): boolean {
  const ssh = windowsSshPath(env);
  return ssh !== null && isPosixRuntimeDir(dirname(ssh));
}

/**
 * The file a PATH spawn of `ssh` runs on Windows, or null. Mirrors libuv's search_path
 * (src/win/process.c), which Node's spawn uses: each dir is tried for `ssh.com`, then
 * `ssh.exe`; the current directory is NOT searched first (probed). A relative PATH entry
 * stays relative, resolving against our cwd exactly as libuv resolves it.
 */
export function windowsSshPath(env: NodeJS.ProcessEnv = process.env): string | null {
  for (const dir of windowsPathDirs(env.PATH ?? env.Path ?? "")) {
    for (const name of ["ssh.com", "ssh.exe"]) {
      // A file, not merely an entry: libuv skips a DIRECTORY named ssh.exe.
      if (statSync(join(dir, name), { throwIfNoEntry: false })?.isFile()) return join(dir, name);
    }
  }
  return null;
}

/**
 * A Windows PATH value split the way libuv splits it: an entry opening with `"` or `'`
 * runs to the matching quote (so it may hold a `;`; unclosed, to the end of the value),
 * then to the next `;`, and one surrounding quote is stripped from each end. A plain
 * `split(";")` kept the quotes, so a quoted dir never matched while the real spawn ran
 * the ssh inside it, and the next install's ssh answered for the wrong root.
 */
export function windowsPathDirs(value: string): string[] {
  const dirs: string[] = [];
  let start = 0;
  while (start <= value.length) {
    let end = start;
    const quote = value[start];
    if (quote === '"' || quote === "'") {
      const close = value.indexOf(quote, start + 1);
      end = close === -1 ? value.length : close;
    }
    const semi = value.indexOf(";", end);
    end = semi === -1 ? value.length : semi;
    let dir = value.slice(start, end);
    if (dir.startsWith('"') || dir.startsWith("'")) dir = dir.slice(1);
    if (dir.endsWith('"') || dir.endsWith("'")) dir = dir.slice(0, -1);
    if (dir) dirs.push(dir);
    start = end + 1;
  }
  return dirs;
}

// An MSYS2 / Git for Windows or Cygwin runtime sits beside the binaries it serves.
function isPosixRuntimeDir(dir: string): boolean {
  return existsSync(join(dir, "msys-2.0.dll")) || existsSync(join(dir, "cygwin1.dll"));
}

/**
 * The files the probe's -F file Includes: ssh's default user config and the system
 * config. On Windows the two ssh builds disagree on paths: MSYS/Cygwin ssh treats
 * `C:/...` as RELATIVE (it became `~/.ssh/C:/...`) and maps `/etc` into its own tree,
 * while Windows' OpenSSH reads `/etc/ssh/ssh_config` off the current drive's root, a
 * directory any user can create -- so each gets only its own spelling.
 */
export function probeConfigIncludes(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  posixBuild: boolean = platform === "win32" ? windowsSshIsPosixBuild(env) : true,
): string[] {
  if (platform !== "win32" || posixBuild) return ["~/.ssh/config", "/etc/ssh/ssh_config"];
  const programData = (env.PROGRAMDATA ?? env.ProgramData ?? "C:/ProgramData").replaceAll("\\", "/");
  return ["~/.ssh/config", `${programData}/ssh/ssh_config`];
}

/** The generated probe config: the probe's options first, then the Includes. */
export function probeConfigText(
  includes: readonly string[],
  pinFiles: readonly string[] = PROBE_PIN_FILES,
  strict: boolean = isStrictHostKeyMode(),
  globalFiles: readonly string[] = [],
  disableKnownHostsCommand = false,
): string {
  const lines = probeOptions(pinFiles, strict, globalFiles, disableKnownHostsCommand).map(([k, v]) => `${k} ${v}`);
  for (const path of includes) {
    // ssh_config has no escape for a double quote inside a quoted argument.
    if (path.includes('"')) continue;
    lines.push(/\s/.test(path) ? `Include "${path}"` : `Include ${path}`);
  }
  return `${lines.join("\n")}\n`;
}

// OpenSSH splices the -F path into the hop's command line UNQUOTED (after its own
// %-token expansion, so no `%` either) and runs it through a shell -- /bin/sh -c on
// POSIX builds, the Windows build's own command line -- so a space, a quote or a
// backslash (Windows separators) would break or reroute it. Forward slashes work for
// every ssh build; any other path means no -F, and the probe falls back to its -o
// flags alone -- correct for a direct host, unprotected through a ProxyJump hop.
//
// `~` is allowed, but not first: Windows 8.3 short names put one in the temp dir
// (C:/Users/JOHNSM~1/AppData/Local/Temp), and sh expands `~` only at the start of a
// word, cmd never. Measured on Git for Windows' OpenSSH_10.6 and
// OpenSSH_for_Windows_9.5: a hop given `-F .../JOHNSM~1/ssh_config` read that file.
const SHELL_SAFE_PATH = /^[A-Za-z0-9_.:/-][A-Za-z0-9_.:/~-]*$/;

const PROBE_DIR_PREFIX = "ssh-mcp-probe-";

/**
 * Where withProbeConfigFile may make its private directory, in order: the temp dir;
 * its resolved long spelling (realpathSync.native expands a Windows 8.3 name, which
 * also matters when a `~` is not the only problem); then ~/.ssh, the user's own
 * directory and never world-writable, for a temp dir that is not shell-safe however it
 * is spelled (a user name with a space). Each attempt is a fresh mkdtemp (0700), so
 * nothing in a shared directory can be pre-planted.
 */
export function probeConfigDirCandidates(base: string = tmpdir(), home: string = homedir()): string[] {
  const dirs = [base];
  try {
    const long = realpathSync.native(base);
    if (long !== base) dirs.push(long);
  } catch {
    // An unresolvable temp dir fails its own mkdtemp below; nothing to add.
  }
  dirs.push(join(home, ".ssh"));
  return dirs;
}

/**
 * Writes `text` to a private temp file, calls `fn` with its forward-slash path (or
 * undefined when no candidate dir yields a shell-safe, writable path), and removes it
 * afterwards, also when `fn` throws. `dirs` is injectable for tests.
 */
export function withProbeConfigFile<T>(
  text: string,
  fn: (configPath: string | undefined) => T,
  dirs: readonly string[] = probeConfigDirCandidates(),
): T {
  let dir: string | undefined;
  let path: string | undefined;
  for (const base of dirs) {
    // The mkdtemp suffix is alphanumeric, so a safe base gives a safe file path; check
    // first so nothing is created in a directory that cannot be used anyway.
    if (!SHELL_SAFE_PATH.test(join(base, `${PROBE_DIR_PREFIX}X`, "ssh_config").replaceAll("\\", "/"))) continue;
    let made: string | undefined;
    try {
      made = mkdtempSync(join(base, PROBE_DIR_PREFIX));
      const file = join(made, "ssh_config").replaceAll("\\", "/");
      if (!SHELL_SAFE_PATH.test(file)) throw new Error("unsafe");
      writeFileSync(file, text, { mode: 0o600 });
      dir = made;
      path = file;
      break;
    } catch {
      if (made) removeProbeDir(made);
    }
  }
  let result: T;
  try {
    result = fn(path);
  } catch (e) {
    if (dir) removeProbeDir(dir);
    throw e;
  }
  // An async `fn` (the probes) is still using the file when it returns its promise, so
  // the file goes when that settles -- removing it here would pull the -F config out from
  // under the ssh it is about to start.
  if (result instanceof Promise) {
    const made = dir;
    return result.finally(() => {
      if (made) removeProbeDir(made);
    }) as T;
  }
  if (dir) removeProbeDir(dir);
  return result;
}

// Cleanup must never replace the probe's result (or the callback's own error): on
// Windows an antivirus scanner briefly holding the new file makes rmSync throw EBUSY /
// EPERM, which a bare call in `finally` turned into the tool's answer. maxRetries
// covers the transient case; a dir that still will not go is left behind (0700, a few
// hundred bytes of the probe's own options) rather than failing the diagnostic.
function removeProbeDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  } catch {
    // See above.
  }
}

/**
 * The line the probe adds when it could not isolate a ProxyJump hop: no candidate dir
 * gave a shell-safe -F path, so the hop ran under the operator's own ssh_config, where
 * e.g. `StrictHostKeyChecking accept-new` can pin the bastion's key. Said rather than
 * silently dropped. Spawns `ssh -G` only on that rare no-file path, with the probe's
 * own login and port (`target`), so a ProxyJump set in a `Match user` block, or one
 * built from %r / %p, is the one ssh took. A ProxyCommand route gets the note too: a
 * nested ssh inside it runs under the operator's config just the same.
 */
async function unisolatedHopNote(host: string, target: SshGTarget = {}): Promise<string | undefined> {
  const cfg = await configLookup(host, target);
  if ("error" in cfg) return undefined;
  const why =
    "no shell-safe temp path was available for the probe's -F config, so the hop ran under your own ssh_config and may have recorded its host key in known_hosts.";
  if (cfg.proxyJump) return `Note: the ProxyJump hop (${cfg.proxyJump}) could not be isolated: ${why}`;
  if (cfg.proxyCommand) {
    return `Note: the hop behind the ProxyCommand (${cfg.proxyCommand}) could not be isolated: ${why}`;
  }
  return undefined;
}

// Runs the shared SSH reachability probe. Callers own their own wording.
//
// Caller MUST validate `host` with isValidHostname first -- this function passes the
// host to ssh positionally and does not re-check it.
//
// The probe WRITES NOTHING. ssh_diagnose is annotated read-only, and this server
// never persists a host key as a side effect of connecting (only ssh_known_hosts_fix
// writes known_hosts). The old `StrictHostKeyChecking=no` with the default files did
// persist: OpenSSH "Permanently added" an unknown host's key to ~/.ssh/known_hosts,
// pinning whatever answered. Now:
//   - StrictHostKeyChecking=accept-new: an unknown host is accepted, matching the
//     connection path's trust-always behaviour (under SSH_MCP_STRICT_HOSTKEYS it is
//     =yes instead, so ssh_test refuses an unpinned host exactly as ssh_exec does), and a CHANGED key is refused with
//     "Host key verification failed." (=no tolerated it and went on to pubkey auth,
//     so a changed key surfaced as Permission denied, or as ok).
//   - the accepted key goes to /dev/null (see PROBE_USER_KNOWN_HOSTS); the files it
//     verifies against are the ones `ssh -G` named for the target, user and global,
//     as the connection path's verifier reads them (probeKnownHostsFiles) -- or,
//     without them, ~/.ssh/known_hosts{,2} and GlobalKnownHostsFile=/dev/null;
//     UpdateHostKeys=no stops the hostkeys-update extension from rewriting
//     known_hosts when the server offers extra keys.
//   - all of the above also reach every ProxyJump hop, through the generated -F file
//     (see withProbeConfigFile); the -o flags alone stop at the outer ssh.
// Measured with both ssh builds above against github.com: an empty scratch file
// stayed empty, and a wrong pinned key failed with "Host key verification failed."
// and left the file unchanged.
//
// No passwords or private-key material transit -- BatchMode=yes suppresses password
// prompts and ssh never sends private keys over the wire. But against an unknown
// host the client attempts pubkey auth with whatever answers on this port, so the
// public keys of the identities it offers are observable to it. For real
// connections, hostVerifier in resolveConfig (src/ssh.ts) applies known_hosts.
export async function probeSshConnection(
  host: string,
  port?: number,
  configDirs: readonly string[] = probeConfigDirCandidates(),
  knownHostsFiles?: KnownHostsFiles,
): Promise<SshProbeResult> {
  const start = Date.now();
  const { ok, stdout, note } = await runIsolatedSsh(
    host,
    (strict, cfg, known) =>
      probeSshArgs(host, port, known.user, strict, cfg, known.global, known.disableCommand === true),
    configDirs,
    knownHostsFiles,
    { port },
  );
  const elapsedMs = Date.now() - start;
  return { outcome: classifySshProbe(ok, stdout), output: stdout, elapsedMs, ...(note ? { note } : {}) };
}

/**
 * Runs `ssh` with the probe's known_hosts isolation: `argsFor` builds the argv from the
 * strict switch and the generated -F path (undefined when none could be made), and is
 * expected to start it with probeIsolationArgs. Shared by probeSshConnection and
 * checkGitSsh (env.ts), so no ssh this server runs for a diagnostic can pin or rewrite
 * a known_hosts entry. `note` is the unisolated-hop caveat (unisolatedHopNote) when no
 * -F file could be made. Callers validate `host`. `knownHostsFiles` is the target's
 * (ScanTarget.knownHostsFiles): the files ssh verifies against, passed to `argsFor` as
 * option words and written into the -F file (probeKnownHostsFiles). `sshGTarget` is the
 * login and port the run dials with (sshGArgs' -l / -p), for the unisolated-hop note's
 * `ssh -G`; a caller that passes `-p` or a `user@` to ssh should pass them here too.
 */
export async function runIsolatedSsh(
  host: string,
  argsFor: (strict: boolean, configFile: string | undefined, known: ProbeKnownHosts) => string[],
  configDirs: readonly string[] = probeConfigDirCandidates(),
  knownHostsFiles?: KnownHostsFiles,
  sshGTarget: SshGTarget = {},
): Promise<{ ok: boolean; stdout: string; note?: string }> {
  const strict = isStrictHostKeyMode();
  const known = probeKnownHostsFiles(knownHostsFiles) ?? PROBE_DEFAULT_KNOWN_HOSTS;
  const text = probeConfigText(probeConfigIncludes(), known.user, strict, known.global, known.disableCommand === true);
  let isolated = false;
  const { ok, stdout } = await withProbeConfigFile(
    text,
    (cfg) => {
      isolated = cfg !== undefined;
      return runArgsAsync("ssh", argsFor(strict, cfg, known));
    },
    configDirs,
  );
  const note = isolated ? undefined : await unisolatedHopNote(host, sshGTarget);
  return { ok, stdout, ...(note ? { note } : {}) };
}

/** Appends the probe's note, if any, to a caller's message. */
export function withProbeNote<R extends { message: string }>(result: R, note: string | undefined): R {
  if (!note) return result;
  // Several messages ("... succeeded") end without a period.
  const sep = /[.!?]$/.test(result.message) ? " " : ". ";
  return { ...result, message: `${result.message}${sep}${note}` };
}

/**
 * `explicitPort` is the caller's port, if any (the probe passes -p only then); `target`
 * is the ssh_config-resolved host:port (resolveScanTarget) for the wording and the
 * known_hosts advice. Without one it is the host as given at the given port, else 22.
 */
export async function checkConnectivity(
  host: string,
  explicitPort?: number,
  target: ScanTarget = { host, port: explicitPort ?? 22, fromConfig: false },
): Promise<DiagnosticResult> {
  if (!isValidHostname(host)) {
    return { status: "error", message: `Invalid hostname: "${host}"` };
  }

  return (await connectivityCheck(host, explicitPort, target)).result;
}

// checkConnectivity plus the probe output, which diagnose() needs to aim its
// replace-key suggestions at the name the refusal is about.
async function connectivityCheck(
  host: string,
  explicitPort: number | undefined,
  target: ScanTarget,
): Promise<{ result: DiagnosticResult; output: string }> {
  const { outcome, output, note } = await probeSshConnection(host, explicitPort, undefined, target.knownHostsFiles);
  return { result: withProbeNote(await connectivityResult(host, target, outcome, output), note), output };
}

async function connectivityResult(
  host: string,
  target: ScanTarget,
  outcome: SshProbeOutcome,
  output: string,
): Promise<DiagnosticResult> {
  const port = target.port;
  switch (outcome) {
    case "ok":
      return { status: "ok", message: `SSH connection to ${host}:${port} succeeded` };
    case "permission-denied":
      return {
        status: "error",
        message: `Permission denied connecting to ${host}:${port}. Your key is not authorized on this host. Check: 1) correct key is loaded (ssh-add -l), 2) key is in remote authorized_keys, 3) correct username.`,
      };
    case "connection-refused":
      return {
        status: "error",
        message: `Connection refused at ${host}:${port}. SSH server is not running on this port or host is blocking connections.`,
      };
    case "timed-out":
      return {
        status: "error",
        message: `Connection timed out to ${host}:${port}. Host may be down, port may be blocked by firewall, or DNS resolution failed.`,
      };
    case "host-key-mismatch": {
      // A changed key on a ProxyJump hop or under a HostKeyAlias is about that name.
      const alias = target.hostKeyAlias;
      // Pin into the first UserKnownHostsFile; remove from the file(s) the stale entry is in.
      const knownHostsFile = firstUserKnownHostsFile(target.knownHostsFiles);
      const removeFrom = await staleKeyFiles(target.host, port, output, alias, target.knownHostsFiles);
      const other = otherHostKeyChangeNote(
        host,
        target.host,
        port,
        output,
        process.platform,
        alias,
        knownHostsFile,
        removeFrom,
      );
      if (other) return { status: "error", message: other };
      // The target's own entry: under a HostKeyAlias that is the alias, which
      // ssh-keyscan cannot resolve, so the fix scans the HostName and records the alias.
      const fix =
        alias !== undefined
          ? replaceHostKeyAliasCommand(alias, target.host, port, host, undefined, knownHostsFile, removeFrom)
          : replaceHostKeyCommand(target.host, port, undefined, knownHostsFile, removeFrom);
      return {
        status: "error",
        message: `Host key verification failed for ${host}. The host key changed (instance recreated?). Fix: ${fix}`,
      };
    }
    case "host-key-unknown": {
      const other = otherHostRefusalNote(
        host,
        target.host,
        port,
        output,
        target.hostKeyAlias,
        firstUserKnownHostsFile(target.knownHostsFiles),
      );
      if (other) return { status: "error", message: other };
      // Both notes are about the HostName / caller-alias spellings, which a HostKeyAlias
      // replaces outright, so they cannot explain an aliased target's refusal.
      const files = target.knownHostsFiles;
      const note =
        target.hostKeyAlias !== undefined
          ? null
          : ((await portPinnedOnlyAt22Note(target.host, port, output, files)) ??
            (await aliasOnlyPinNote(host, target.host, port, output, files)));
      if (note) return { status: "error", message: `Host ${note}` };
      return {
        status: "error",
        message: `Host ${host} (port ${port}) is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on, so it is refused. To pin it: ${pinHostKeyCommand(target, host)}`,
      };
    }
    case "dns-failure":
      return {
        status: "error",
        message: `Could not resolve hostname "${host}". Check DNS, /etc/hosts, or SSH config aliases.`,
      };
    default:
      return { status: "error", message: `SSH connection failed: ${output}` };
  }
}

// Tests a single (already un-negated) ssh_config host pattern against a hostname:
// `*` matches any run of characters (including none), `?` exactly one, and every
// other character only itself -- `[`, `.`, `+` and the rest are literal, as in
// OpenSSH's match_pattern.
//
// CASE-SENSITIVE, deliberately. ssh matches Host patterns against the host as typed,
// before lowercasing it for HostName. Measured with `ssh -G` on OpenSSH_10.6p2 and
// OpenSSH_for_Windows_9.5p2: `Host Prod` selects `Prod` but neither `prod` nor
// `PROD`. Folding case would report a block for `prod` that ssh does not apply --
// the wrong-way-round failure this diagnostic must not have.
//
// A linear glob walk, not a regex: translating `*` to `.*` backtracked
// polynomially (`Host *a*a*a*a*a*a*b` against 250 `a`s ran for minutes, blocking the
// event loop). Two pointers with one saved star position: on a mismatch, retry from
// the LAST `*` with it absorbing one more host character. Earlier stars never need
// revisiting, because a later star can absorb anything an earlier one could, so the
// walk is O(pattern x host) worst case with no exponential branching.
function matchesHostPattern(pattern: string, host: string): boolean {
  let p = 0;
  let h = 0;
  let star = -1; // pattern index just after the last `*` seen
  let starHost = 0; // host index that `*` is currently absorbing up to
  while (h < host.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === host[h])) {
      p++;
      h++;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = ++p;
      starHost = h;
    } else if (star !== -1) {
      p = star;
      h = ++starHost;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
}

// Decides whether a `Host` line's pattern list selects `host`, per ssh_config(5)
// PATTERNS: the list is WHITESPACE-separated (see the file header -- commas are
// not separators on a `Host` line), a leading `!` negates, and "if a negated
// entry is matched, then the Host entry is ignored, regardless of whether any
// other patterns on the line match". So the rule is
// `some positive match AND no negated match` -- NOT `some match`, which is the
// wrong way round for `Host * !prod` (the `*` would otherwise select prod, the
// exact host the operator excluded).
function hostLineSelects(patternList: string, host: string): boolean {
  let positive = false;
  for (const raw of patternList.split(/\s+/)) {
    if (!raw) continue;
    const negated = raw.startsWith("!");
    const pattern = negated ? raw.slice(1) : raw;
    if (!pattern) continue;
    if (!matchesHostPattern(pattern, host)) continue;
    if (negated) return false;
    positive = true;
  }
  return positive;
}

export function checkSshConfig(host: string): DiagnosticResult {
  const configPath = join(homedir(), ".ssh", "config");

  if (!existsSync(configPath)) {
    return { status: "ok", message: "No ~/.ssh/config file (using defaults)" };
  }

  try {
    const content = readFileSync(configPath, "utf8");
    // Split on CRLF or LF. A CRLF config would otherwise leave a trailing `\r` on
    // every line, which defeats the comment strip below (JS `.` excludes `\r`, so
    // `#.*$` cannot reach end-of-line) and trails into every reported directive.
    // Same hazard ssh-config.ts documents for `ssh -G` output on Windows.
    const lines = content.split(/\r?\n/);
    // Directives before the first Host/Match line are global: ssh applies them to
    // every host (measured: a leading `User globaluser` showed up in `ssh -G` for
    // every name tried). So the walk starts INSIDE a block that selects this host,
    // and the first such directive is labelled so the operator can tell it apart.
    let inHostBlock = true;
    let inGlobals = true;
    const hostConfig: string[] = [];

    for (const rawLine of lines) {
      // Strip `#`-to-end-of-line BEFORE anything else. ssh does this, and not doing
      // it broke the parser in both directions (probed against OpenSSH_10.2p1):
      //   `Host bastion  # jump box for prod` -- ssh applies the block to `bastion`
      //     only, but tokenising the comment made `prod` a pattern and reported the
      //     whole block as prod's config (a directive ssh does NOT apply).
      //   `Host *  # !prod` -- ssh applies the block to prod, but `!prod` inside the
      //     comment read as a real negation and disqualified the line (omitting a
      //     directive ssh DOES apply).
      // The `#` must START A TOKEN to be a comment -- ssh treats a mid-token `#` as
      // an ordinary pattern character. Probed: with `Host foo#bar`, `ssh -G foo#bar`
      // matches and `ssh -G foo` does not, so cutting at any `#` would truncate the
      // pattern to `foo` and select a host ssh does NOT select -- wrong-way-round,
      // the one failure mode this parser must not have.
      // Known limitation: ssh honours `#` inside a quoted value (e.g. a ProxyCommand
      // argument), and this does not -- such a line is truncated early here. That
      // direction is INCOMPLETE, never wrong-way-round, which is the invariant the
      // note at the top of this file claims.
      const trimmed = rawLine.replace(/(^|\s)#.*/, "$1").trim();
      // `Host foo` and `Host=foo` are both valid separators in ssh_config. The
      // character class also keeps `HostName foo` from being read as a Host line
      // (after "Host" comes "N", which is neither whitespace nor "=").
      if (/^(Host|Match)[\s=]/i.test(trimmed)) inGlobals = false;
      if (/^Host[\s=]/i.test(trimmed)) {
        const patternList = trimmed.replace(/^Host[\s=]+/i, "").trim();
        inHostBlock = hostLineSelects(patternList, host);
        if (inHostBlock) hostConfig.push(trimmed);
      } else if (/^Match[\s=]/i.test(trimmed)) {
        // A `Match` line ends the current Host block. Its criteria (exec, user,
        // final, ...) are not evaluated here, so nothing inside it is reported --
        // reporting it unconditionally would attribute conditional directives to
        // this host. `ssh -G` is the authority; see the note at the top of this file.
        inHostBlock = false;
      } else if (inHostBlock && trimmed) {
        if (inGlobals && hostConfig.length === 0) hostConfig.push("# global (before any Host line):");
        hostConfig.push(trimmed);
      }
      // Empty lines within a Host block are valid SSH config syntax and must
      // not end the block. The next `Host` line resets inHostBlock correctly.
    }

    if (hostConfig.length === 0) {
      return { status: "ok", message: `No SSH config entry for "${host}" (using defaults)` };
    }

    return { status: "ok", message: `SSH config for "${host}":\n${hostConfig.join("\n")}` };
  } catch {
    return { status: "warning", message: "Could not read ~/.ssh/config" };
  }
}

/**
 * ssh_config's IdentityAgent for the target, classified the way the connection path
 * (resolveAgentSocket, ssh.ts) resolves it: unset or the `SSH_AUTH_SOCK` keyword ->
 * "env", the agent checkSshAgent probed; `none` -> no agent; `$NAME` (no braces) ->
 * that variable's value, and an unset variable means no agent (OpenSSH does not fall
 * back to SSH_AUTH_SOCK, nor to the Windows pipe -- `$SSH_AUTH_SOCK` included: only the
 * bare keyword or no IdentityAgent at all gets the pipe). A socket equal to the one the
 * check probed (SSH_AUTH_SOCK's value, else on win32 the default pipe in any spelling)
 * is the env agent again. Anything else is another agent this check cannot see into.
 */
type HostAgent = { kind: "env" } | { kind: "none" } | { kind: "other"; display: string };
function classifyIdentityAgent(raw: string | undefined): HostAgent {
  if (raw === undefined || raw === "" || raw === "SSH_AUTH_SOCK") return { kind: "env" };
  if (raw === "none") return { kind: "none" };
  const win = process.platform === "win32";
  const probed = process.env.SSH_AUTH_SOCK || (win ? WINDOWS_AGENT_PIPE : undefined);
  let sock = raw;
  if (raw.startsWith("$") && !raw.startsWith("${")) {
    const value = process.env[raw.slice(1)] || undefined;
    if (value === undefined) return { kind: "none" };
    sock = value;
  }
  // Windows pipe names are case-insensitive, and `//./pipe/x` is the same pipe.
  const same = (a: string, b: string) =>
    win ? a.replace(/\//g, "\\").toLowerCase() === b.replace(/\//g, "\\").toLowerCase() : a === b;
  if (probed !== undefined && same(sock, probed)) return { kind: "env" };
  return { kind: "other", display: sock === raw ? raw : `${raw} (${sock})` };
}

/**
 * The agent check, downgraded from error to warning when this host does not need the
 * agent SSH_AUTH_SOCK names: ssh_config gives it an IdentityAgent (what its connections
 * use instead), or (POSIX) SSH_AUTH_SOCK is merely unset while a key file is usable (offered
 * without an agent; only an encrypted one needs it). A SET but dead SSH_AUTH_SOCK stays
 * an error: connections still offer that socket.
 */
function agentWithAlternatives(
  agent: DiagnosticResult,
  keys: DiagnosticResult,
  identityAgent: string | undefined,
): DiagnosticResult {
  if (agent.status !== "error") return agent;
  if (identityAgent !== undefined) {
    return {
      status: "warning",
      message: `${agent.message} ssh_config sets IdentityAgent ${identityAgent} for this host, which its connections use instead.`,
    };
  }
  if (process.env.SSH_AUTH_SOCK) return agent;
  if (process.platform !== "win32" && keys.status === "ok") {
    return {
      status: "warning",
      message: `${agent.message} Connections still offer the key file on disk; an encrypted key needs an agent to hold its passphrase.`,
    };
  }
  return agent;
}

/**
 * `port` is the caller's explicit port, if any. The ssh probe gets only that (ssh then
 * applies ssh_config itself); the known_hosts checks and keyscan advice use the
 * resolveScanTarget host:port, returned as `target` for the report header.
 */
export async function diagnose(host: string, port?: number): Promise<DiagnosticReport> {
  const checks: Array<{ name: string } & DiagnosticResult> = [];
  const suggestions: string[] = [];

  if (!isValidHostname(host)) {
    return {
      overall: "error",
      checks: [{ name: "Input Validation", status: "error", message: `Invalid hostname: "${host}"` }],
      suggestions: [INVALID_HOSTNAME_SUGGESTION],
    };
  }

  const agentCheck = await checkSshAgent();
  // The target's ssh -G (one spawn, shared with the known_hosts target below) says what
  // else authenticates: its IdentityFile list and IdentityAgent.
  const { target, cfg } = await resolveScanTargetWithConfig(host, port);
  const hostAgent = classifyIdentityAgent(cfg?.all.identityagent);
  const identityAgent = hostAgent.kind === "other" ? hostAgent.display : undefined;
  const keys = checkSshKeys({
    // Only the agent this host's connections actually offer: the SSH_AUTH_SOCK one the
    // check probed. `none`, an unset `$NAME`, or another socket do not offer its keys.
    agentHasKeys: hostAgent.kind === "env" && agentCheck.status === "ok",
    identityFiles: readableIdentityFiles(cfg?.identityFile ?? []),
    ...(identityAgent !== undefined ? { identityAgent } : {}),
  });
  const agent = agentWithAlternatives(agentCheck, keys, identityAgent);

  checks.push({ name: "SSH Agent", ...agent });
  if (agent.status === "error") suggestions.push(agentStartSuggestion());
  // A stale SSH_AUTH_SOCK beside a live Windows agent is a warning too, and loading
  // a key is not its fix -- the check's own message names the real one.
  if (agent.status === "warning" && agent.message.includes("no keys loaded")) {
    suggestions.push("Load your key: ssh-add ~/.ssh/id_ed25519");
  }

  checks.push({ name: "SSH Keys", ...keys });
  if (keys.status === "error") suggestions.push('Generate a key: ssh-keygen -t ed25519 -C "your@email.com"');

  const config = checkSshConfig(host);
  checks.push({ name: "SSH Config", ...config });

  // The alias too: ssh_exec's verifier consults both names (see checkKnownHosts). And the
  // same files and HostKeyAlias the verifier uses, so the two cannot disagree.
  const known = await checkKnownHosts(target.host, target.port, [host], {
    files: target.knownHostsFiles,
    hostKeyAlias: target.hostKeyAlias,
    callerHost: host,
  });
  checks.push({ name: "Known Hosts", ...known });
  if (known.status === "warning") suggestions.push(`Add host key: ${pinHostKeyCommand(target, host)}`);

  const { result: conn, output: connOutput } = await connectivityCheck(host, port, target);
  checks.push({ name: "Connectivity", ...conn });
  if (conn.status === "error" && conn.message.includes("Host key verification")) {
    // The stale entry is the one the refusal names: a ProxyJump hop's or a
    // HostKeyAlias's when it is not the target's own.
    const other = otherHostKeyChange(target.host, target.port, connOutput, target.hostKeyAlias);
    const stale = other ?? target;
    // The new key is pinned into the first UserKnownHostsFile (a hop's is taken to be the
    // target's, see otherHostKeyChangeNote); the stale entry is dropped from the file(s)
    // it is actually in (staleKeyFiles), falling back to that first file.
    const knownHostsFile = firstUserKnownHostsFile(target.knownHostsFiles);
    const removeFrom = await staleKeyFiles(
      target.host,
      target.port,
      connOutput,
      target.hostKeyAlias,
      target.knownHostsFiles,
    );
    if (other === undefined && target.hostKeyAlias !== undefined) {
      // The target's own HostKeyAlias entry: never `ssh-keyscan -H <alias>`, which cannot
      // resolve. One line on every platform; it already drops the stale entry first.
      suggestions.push(
        `Replace stale host key: ${replaceHostKeyAliasCommand(target.hostKeyAlias, target.host, target.port, host, undefined, knownHostsFile, removeFrom)}`,
      );
    } else {
      // A hop's bare changed name may be its own HostKeyAlias, which the scan below
      // cannot resolve: the same caveat otherHostKeyChangeNote gives, on the line that scans.
      const caveat = other !== undefined && knownHostsFile !== null ? hostKeyAliasCaveat(other) : "";
      const withCaveat = (line: string) => (caveat === "" ? line : `${line} (${caveat})`);
      if (process.platform === "win32" || knownHostsFile === null) {
        // One line: the win32 remedy leads with ssh_known_hosts_fix, which removes the
        // stale key itself, so a separate `ssh-keygen -R` step ahead of it is redundant.
        // With `UserKnownHostsFile none` there is no user file to do either step in.
        suggestions.push(
          withCaveat(
            `Replace stale host key: ${replaceHostKeyCommand(stale.host, stale.port, undefined, knownHostsFile, removeFrom)}`,
          ),
        );
      } else {
        suggestions.push(
          `Remove stale host key: ${removeHostKeyCommand(stale.host, stale.port, undefined, knownHostsFile, removeFrom)}`,
        );
        suggestions.push(
          withCaveat(`Re-add host key: ${keyscanCommand(stale.host, stale.port, undefined, knownHostsFile)}`),
        );
      }
    }
  }
  if (conn.status === "error" && conn.message.includes("Permission denied")) {
    suggestions.push("Check loaded keys: ssh-add -l");
    suggestions.push("Verify correct username for this host");
  }

  const overall = checks.some((c) => c.status === "error")
    ? "error"
    : checks.some((c) => c.status === "warning")
      ? "warning"
      : "ok";

  return { overall, checks, suggestions, target };
}
