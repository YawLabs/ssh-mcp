import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  agentChildEnv,
  aliasOnlyPinNote,
  classifySshProbe,
  firstUserKnownHostsFile,
  isValidHostname,
  type KnownHostsFile,
  knownHostsAliasName,
  otherHostKeyChange,
  otherHostKeyChangeNote,
  otherHostRefusalNote,
  type PrivateKeyCandidate,
  pinHostKeyCommand,
  portPinnedOnlyAt22Note,
  probeIsolationArgs,
  probeSshConnection,
  removeEntrySteps,
  replaceHostKeyAliasCommand,
  replaceHostKeyCommand,
  resolveScanTarget,
  runArgsAsync,
  runIsolatedSsh,
  type ScanTarget,
  type SshGTarget,
  type SshProbeOutcome,
  scanPrivateKeyFiles,
  sshGArgs,
  staleEntryFiles,
  staleKeyFiles,
  WINDOWS_AGENT_PIPE,
  WINDOWS_AGENT_START_COMMAND,
  withProbeNote,
} from "./diagnose.js";
import { expandTilde, knownHostsTargets, unbracketHost } from "./ssh.js";
import { parseSshConfigOutput } from "./ssh-config.js";

export interface KeyInfo {
  name: string;
  path: string;
  type: string;
  fingerprint?: string;
  loadedInAgent: boolean;
}

export interface AgentResult {
  running: boolean;
  reachable: boolean;
  socket?: string;
  keys: string[];
  started: boolean;
  env?: { SSH_AUTH_SOCK?: string; SSH_AGENT_PID?: string };
  message: string;
}

/** Child-env override that reaches one agent channel; see agentChildEnv in diagnose.ts. */
type AgentEnv = Record<string, string | undefined>;

// Runs `ssh-add -l` against a specific agent channel and shapes the result into
// an AgentResult if the agent was reachable. Returns null if ssh-add couldn't
// talk to any agent on this channel (so the caller can try the next fallback).
//
// Channel selection is `agentChildEnv` (diagnose.ts): SSH_AUTH_SOCK is SET to the
// socket the caller asked about -- a Unix path or a custom named pipe -- and UNSET
// only for the default Windows pipe, which Windows ssh-add reaches on its own when
// no SSH_AUTH_SOCK is present. Unsetting (rather than not passing one) keeps a stale
// SSH_AUTH_SOCK in the parent env from redirecting ssh-add away from that pipe.
//
// `sshAdd` is the binary that reached the agent; follow-up ssh-add calls on the same
// channel run it too (see win32SshAddFallback for the one case it is not `ssh-add`).
async function probeAgent(
  socket: string,
  agentLabel: string,
  env: AgentEnv,
): Promise<{ agent: AgentResult; sshAdd: string } | null> {
  let sshAdd = "ssh-add";
  let { stdout, ok } = await runArgsAsync(sshAdd, ["-l"], { env });
  let noIdentities = stdout.includes("no identities");
  const fallback = !ok && !noIdentities ? win32SshAddFallback(socket) : undefined;
  if (fallback !== undefined) {
    sshAdd = fallback;
    ({ stdout, ok } = await runArgsAsync(sshAdd, ["-l"], { env }));
    noIdentities = stdout.includes("no identities");
  }
  if (!ok && !noIdentities) return null;
  const keys = ok && !noIdentities ? stdout.split("\n").filter(Boolean) : [];
  const agent: AgentResult = {
    running: true,
    reachable: true,
    socket,
    keys,
    started: false,
    message:
      keys.length > 0
        ? `${agentLabel} running with ${keys.length} key(s) loaded`
        : `${agentLabel} running but no keys loaded. Use ssh_key_load to add one.`,
  };
  return { agent, sshAdd };
}

// PID of an ssh-agent we spawned ourselves, so shutdown can reap it. Without this
// every ssh-mcp run that spawned its own agent would leave a daemon behind.
let startedAgentPid: number | null = null;

export function killStartedAgent(): void {
  if (startedAgentPid === null) return;
  try {
    process.kill(startedAgentPid);
  } catch {
    // Already gone
  }
  startedAgentPid = null;
}

/**
 * On Windows, the default OpenSSH pipe in whatever spelling it arrived in (ssh2 and MSYS
 * write `//./pipe/openssh-ssh-agent`) becomes WINDOWS_AGENT_PIPE, so agentChildEnv unsets
 * SSH_AUTH_SOCK for it and win32SshAddFallback recognises it. Any other socket, or any
 * other platform, is returned unchanged.
 */
function canonicalAgentSocket(socket: string): string {
  if (process.platform !== "win32") return socket;
  return socket.replace(/\//g, "\\").toLowerCase() === WINDOWS_AGENT_PIPE ? WINDOWS_AGENT_PIPE : socket;
}

/**
 * The second ssh-add to try when the bare one could not reach the DEFAULT Windows pipe:
 * the Win32-OpenSSH build in System32, when it is installed. The pipe is reached by
 * running ssh-add with SSH_AUTH_SOCK unset, and only Win32-OpenSSH then falls back to
 * the pipe. An MSYS / Git-for-Windows ssh-add -- the bare `ssh-add` on PATH when the MCP
 * host was launched from Git Bash -- never tries it (measured: /usr/bin/ssh-add with
 * SSH_AUTH_SOCK unset -> "Could not open a connection to your authentication agent",
 * exit 2), so every agent tool reported "not running" while ssh_exec, whose ssh2 dials
 * the pipe itself, worked. Undefined for any other socket or platform, or with no
 * System32 copy: the bare name's answer stands.
 */
function win32SshAddFallback(socket: string): string | undefined {
  if (process.platform !== "win32" || socket.toLowerCase() !== WINDOWS_AGENT_PIPE) return undefined;
  const system32 = join(process.env.SystemRoot || "C:\\Windows", "System32", "OpenSSH", "ssh-add.exe");
  return existsSync(system32) ? system32 : undefined;
}

/**
 * The agent ssh_config's IdentityAgent points connections at, which the connection path
 * offers INSTEAD of $SSH_AUTH_SOCK and the Windows pipe -- never as well, and with no
 * fallback when it does not answer (resolveAgentSocket, ssh.ts). `sock` is undefined when
 * that is no agent at all (`none`, or a `$VAR` that is unset). Null when ssh_config sets
 * no IdentityAgent (or the SSH_AUTH_SOCK keyword, which means the same) or `ssh -G` could
 * not answer -- then the plain SSH_AUTH_SOCK / pipe order is the connection's order too.
 */
interface ConfiguredAgent {
  raw: string;
  sock: string | undefined;
  /** The host whose `ssh -G` answer this is. */
  host: string;
}

// Only when the caller names the host it will connect to: IdentityAgent is per host (a
// `Host` / `Match` block), and with no host there is no `ssh -G` to ask -- the tools then
// keep the plain SSH_AUTH_SOCK / pipe order, with no extra spawn.
//
// The lookup is the connection path's own (resolveFromSshConfig, ssh.ts): the same
// `ssh -G` argv, with the caller's login and port (`target`, through sshGArgs), because an
// IdentityAgent set in a `Match user` block or built from %r / %p depends on them; and the
// same hosts -- a bare IPv6 literal is looked up as given, while a host that is not
// argv-safe (an IDN) never reaches ssh -G there, so it gets no IdentityAgent here either.
// configLookup would refuse the bare IPv6 literal, so it is not used.
async function configuredIdentityAgent(
  host: string | undefined,
  target: SshGTarget = {},
): Promise<ConfiguredAgent | null> {
  if (host === undefined) return null;
  // Mirrors sshGHostIsArgvSafe (ssh.ts): IPv6 is checked in its bracketed form.
  const bare = unbracketHost(host);
  if (!isValidHostname(bare.includes(":") ? `[${bare}]` : bare)) return null;
  const { stdout, ok } = await runArgsAsync("ssh", sshGArgs(host, target));
  if (!ok) return null;
  const raw = parseSshConfigOutput(stdout).all.identityagent;
  if (!raw || raw === "SSH_AUTH_SOCK") return null;
  if (raw === "none") return { raw, sock: undefined, host };
  // `$NAME` (no braces) names the variable holding the socket; unset means no agent.
  if (raw.startsWith("$") && !raw.startsWith("${")) return { raw, sock: process.env[raw.slice(1)] || undefined, host };
  // Same spelling rules as resolveAgentSocket: ssh -G already expanded ~ and tokens; an
  // MSYS ssh prints its own `/c/...` drive spelling, which Node on Windows cannot open.
  let sock = expandTilde(raw, homedir());
  if (process.platform === "win32") {
    const msys = /^\/([a-zA-Z])\//.exec(sock);
    if (msys) sock = `${msys[1].toUpperCase()}:/${sock.slice(3)}`;
  }
  return { raw, sock, host };
}

/** What to tell the operator when the agent the tools reached is not the IdentityAgent one. */
function identityAgentCaveat(configured: ConfiguredAgent): string {
  const where = `in ssh_config for ${configured.host}`;
  if (configured.raw === "none") {
    return `Note: IdentityAgent none is set ${where}, so connections offer no agent at all and ssh_exec will not see this agent's keys. Remove that line, or pass privateKeyPath.`;
  }
  if (configured.sock === undefined) {
    return `Note: IdentityAgent ${configured.raw} is set ${where}, and ${configured.raw.slice(1)} is not set in this server's environment, so connections offer no agent and ssh_exec will not see this agent's keys.`;
  }
  return `Note: IdentityAgent ${JSON.stringify(configured.raw)} is set ${where}, and connections use that agent, but nothing answers there, so ssh_exec will not see this agent's keys. Start the agent that socket belongs to, or correct or remove the IdentityAgent line.`;
}

/** A reachable agent plus the child-env override that reached it. */
interface AgentChannel {
  agent: AgentResult;
  /**
   * Pass this to every follow-up ssh-add (load, list) so it talks to the SAME agent
   * the probe found. Undefined means "the inherited process.env already points there".
   */
  env?: AgentEnv;
  /** The ssh-add binary that reached it (probeAgent); undefined means the bare `ssh-add`. */
  sshAdd?: string;
  /**
   * Set when the agent reached is not the one ssh_exec offers: ssh_config's IdentityAgent
   * names another agent (or none) and that one did not answer, or (no IdentityAgent) the
   * agent was reached only through the Windows named pipe while SSH_AUTH_SOCK names a
   * socket where nothing answers -- the connection path (resolveAgentSocket, ssh.ts) uses
   * SSH_AUTH_SOCK before the pipe. Either way a key reported as running/loaded here is
   * not what ssh_exec sees. The stale-socket wording is shared with checkSshAgent.
   */
  caveat?: string;
}

function staleSockCaveat(sock: string): string {
  return `Note: SSH_AUTH_SOCK is set to "${sock}", where no agent answers, and connections use SSH_AUTH_SOCK first, so ssh_exec will not see this agent's keys. Unset SSH_AUTH_SOCK so every tool reaches the agent through its named pipe.`;
}

/** findReachableAgent's answer: the channel (null when nothing answered) and any caveat. */
interface AgentSearch {
  channel: AgentChannel | null;
  /** The IdentityAgent caveat, set whenever the configured agent was not the one reached. */
  configCaveat?: string;
}

// Finds an agent that answers, without starting one: ssh_config IdentityAgent first (when
// it names a socket -- the only agent connections to `host` offer), then SSH_AUTH_SOCK,
// then (on Windows) the OpenSSH service's named pipe, which is the connection path's order
// when no IdentityAgent applies. When IdentityAgent is set but did not answer, whatever is
// found after it carries a caveat: connections still offer only the IdentityAgent socket
// (or, for `none` / an unset `$VAR`, no agent), not this one.
//
// The pipe is tried whenever the SSH_AUTH_SOCK path didn't yield a reachable agent --
// including the case where SSH_AUTH_SOCK is set but stale (e.g. a leftover Unix-style
// path from WSL or a prior session). Without this fall-through, a Windows user with a
// stale SSH_AUTH_SOCK never reaches the named-pipe attempt and gets "not running"
// while the actual OpenSSH agent service is up. process.env is NOT changed, which is
// why the channel's env travels with the result: a follow-up ssh-add with the
// inherited stale SSH_AUTH_SOCK fails "Error connecting to agent" (measured with
// Windows' own ssh-add, which honours a stale value).
async function findReachableAgent(host?: string, target?: SshGTarget): Promise<AgentSearch> {
  const configured = await configuredIdentityAgent(host, target);
  // A socket the IdentityAgent step already probed without an answer (`$SSH_AUTH_SOCK`,
  // or the pipe itself) is not probed a second time below.
  const configuredSock = configured?.sock !== undefined ? canonicalAgentSocket(configured.sock) : undefined;
  if (configuredSock !== undefined) {
    const env = agentChildEnv(configuredSock);
    const hit = await probeAgent(configuredSock, "ssh-agent (ssh_config IdentityAgent)", env);
    if (hit) return { channel: { ...hit, env } };
  }
  const configCaveat = configured ? identityAgentCaveat(configured) : undefined;
  const rawSock = process.env.SSH_AUTH_SOCK;
  const sock = rawSock ? canonicalAgentSocket(rawSock) : undefined;
  if (sock && sock !== configuredSock) {
    const env = agentChildEnv(sock);
    const hit = await probeAgent(sock, "ssh-agent", env);
    if (hit) return { channel: { ...hit, env, caveat: configCaveat }, configCaveat };
  }
  // SSH_AUTH_SOCK already named the default pipe and it did not answer: probing it again
  // would only repeat the same ssh-add calls.
  if (process.platform === "win32" && sock !== WINDOWS_AGENT_PIPE && configuredSock !== WINDOWS_AGENT_PIPE) {
    const env = agentChildEnv(WINDOWS_AGENT_PIPE);
    const hit = await probeAgent(WINDOWS_AGENT_PIPE, "Windows OpenSSH agent", env);
    // The IdentityAgent caveat supersedes the stale-socket one: with IdentityAgent set,
    // SSH_AUTH_SOCK is not what connections use either.
    const caveat = configCaveat ?? (sock ? staleSockCaveat(sock) : undefined);
    if (hit) return { channel: { ...hit, env, caveat }, configCaveat };
  }
  return { channel: null, configCaveat };
}

/**
 * `host`, when given, is the host the caller is about to connect to, and `target` the
 * login and port it will connect with (ssh_exec's `username` / `port`): when that host's
 * ssh_config IdentityAgent (from `ssh -G`, resolved as ssh_exec resolves it) names a
 * socket that answers, that agent is used, since it is the only one connections offer.
 * Otherwise the plain order applies and the result carries a note saying so.
 */
export async function ensureAgent(host?: string, target?: SshGTarget): Promise<AgentResult> {
  const { agent, caveat } = await ensureAgentChannel(host, target);
  return caveat ? { ...agent, message: `${agent.message} ${caveat}` } : agent;
}

// ensureAgentChannel runs one call at a time. It used to be synchronous, so two calls
// could never interleave; awaited, two concurrent ssh_agent_ensure / ssh_key_load calls on
// a machine with no agent would both find none and both run `ssh-agent -s`, and the first
// agent would be orphaned (startedAgentPid keeps only the last one).
let agentChannelQueue: Promise<unknown> = Promise.resolve();

function ensureAgentChannel(host?: string, target?: SshGTarget): Promise<AgentChannel> {
  const run = agentChannelQueue.then(() => ensureAgentChannelNow(host, target));
  agentChannelQueue = run.catch(() => {});
  return run;
}

async function ensureAgentChannelNow(host?: string, target?: SshGTarget): Promise<AgentChannel> {
  const { channel, configCaveat } = await findReachableAgent(host, target);
  if (channel) return channel;

  if (process.platform === "win32") {
    // Skip the `ssh-agent -s` spawn below: on win32 it either errors (no Bourne-shell
    // output) or, in Git Bash with a Unix-ish ssh-agent.exe, spawns an agent whose
    // socket the rest of the stack can't reach. Return the Windows-specific error
    // directly so we don't orphan a process.
    return {
      agent: {
        running: false,
        reachable: false,
        keys: [],
        started: false,
        message: `Windows OpenSSH agent not running. Start it: ${WINDOWS_AGENT_START_COMMAND}`,
      },
      caveat: configCaveat,
    };
  }

  const agent = await startAgent();
  return agent.started ? { agent, caveat: configCaveat } : { agent };
}

async function startAgent(): Promise<AgentResult> {
  // Try to start a new agent (Unix)
  const { stdout, ok } = await runArgsAsync("ssh-agent", ["-s"]);
  if (ok) {
    const sockMatch = stdout.match(/SSH_AUTH_SOCK=([^;]+)/);
    const pidMatch = stdout.match(/SSH_AGENT_PID=([^;]+)/);
    if (sockMatch) {
      process.env.SSH_AUTH_SOCK = sockMatch[1];
      if (pidMatch) {
        process.env.SSH_AGENT_PID = pidMatch[1];
        startedAgentPid = Number.parseInt(pidMatch[1], 10);
      }
      return {
        running: true,
        reachable: true,
        socket: sockMatch[1],
        keys: [],
        started: true,
        env: { SSH_AUTH_SOCK: sockMatch[1], SSH_AGENT_PID: pidMatch?.[1] },
        message:
          "Started new ssh-agent scoped to the ssh-mcp server process. " +
          "Your shell's environment is NOT modified — this agent is only visible " +
          "to this MCP server and is stopped when the server shuts down normally " +
          "(a force-killed server leaves it running). " +
          "No keys loaded yet — use ssh_key_load to add one.",
      };
    }
  }

  // Unix-only path: Windows returns from the named-pipe block above before reaching here.
  return {
    running: false,
    reachable: false,
    keys: [],
    started: false,
    message: 'Could not start ssh-agent. Run manually: eval "$(ssh-agent -s)"',
  };
}

// The key type ssh-keygen itself reports: `ssh-keygen -lf` prints
// `<bits> <fingerprint> <comment> (TYPE)`, and the trailing parenthesized type is
// authoritative -- it is parsed from key material, not guessed from a name. (Real
// ssh-keygen reads `<file>.pub` first when one exists, so a mismatched .pub decides
// both the type and the fingerprint.) -l reads only
// the unencrypted public-key portion of an OpenSSH file, so no passphrase prompt
// occurs even for passphrased keys. Anchored at end of output, so a preamble line
// cannot win.
function keyTypeFromFingerprint(fingerprintOutput: string): string | null {
  const match = fingerprintOutput.match(/\(([^)]+)\)\s*$/);
  return match ? match[1].toLowerCase() : null;
}

// Fallback used only when ssh-keygen could not answer. `content` is the private key
// file as the scan already read it through its fd; it is passed in rather than
// re-read here by path, which could see a different file.
function guessKeyType(filePath: string, fileName: string, content: string): string {
  // The .pub file, when present.
  const pubPath = `${filePath}.pub`;
  if (existsSync(pubPath)) {
    try {
      const pub = readFileSync(pubPath, "utf8");
      if (pub.includes("ssh-ed25519")) return "ed25519";
      if (pub.includes("ssh-rsa")) return "rsa";
      if (pub.includes("ecdsa")) return "ecdsa";
      if (pub.includes("ssh-dss")) return "dsa";
    } catch {
      // fall through
    }
  }

  // Type-specific PEM banners. Modern OpenSSH wraps every type in the generic
  // `OPENSSH PRIVATE KEY`, which none of these match.
  if (content.includes("RSA PRIVATE KEY")) return "rsa";
  if (content.includes("EC PRIVATE KEY")) return "ecdsa";
  if (content.includes("DSA PRIVATE KEY")) return "dsa";

  // Last resort: the filename, matched on whole tokens -- a substring test read
  // `universal_deploy` as rsa. Token match also keeps `ecdsa` from reading as dsa.
  const tokens = new Set(fileName.toLowerCase().split(/[^a-z0-9]+/));
  for (const type of ["ed25519", "rsa", "ecdsa", "dsa"]) {
    if (tokens.has(type)) return type;
  }

  return "unknown";
}

/**
 * Outcome of a ~/.ssh scan. An empty `keys` array on its own is ambiguous -- it is what
 * "there is no ~/.ssh", "~/.ssh could not be read" and "~/.ssh holds no private keys" all
 * produce -- and only the last of those is remediated by generating a key. `status` is the
 * discriminator that tells them apart:
 *
 *   "ok"          the directory was read; `keys` is what it holds (possibly nothing)
 *   "no-dir"      ~/.ssh does not exist (a fresh machine -- ssh-keygen will create it)
 *   "unreadable"  readdir threw: permission denied, or a non-directory at that path.
 *                 `reason` carries the underlying errno message.
 *
 * `keys` is always present and always empty for the two non-"ok" statuses, so a caller that
 * only wants the keys can read it without narrowing first.
 */
export type SshKeyListing =
  | { status: "ok"; dir: string; keys: KeyInfo[]; caveat?: string }
  | { status: "no-dir"; dir: string; keys: KeyInfo[] }
  | { status: "unreadable"; dir: string; keys: KeyInfo[]; reason: string };

/**
 * Thin wrapper kept for every caller that only needs the keys: it discards the reason a
 * scan came back empty. Prefer listSshKeysDetailed when an empty result has to be
 * explained to a human or an agent -- see the type above for why.
 */
export async function listSshKeys(): Promise<KeyInfo[]> {
  return (await listSshKeysDetailed()).keys;
}

/** `host` / `target`: as for ensureAgent -- the agent its ssh_config IdentityAgent names decides "loaded". */
export async function listSshKeysDetailed(host?: string, target?: SshGTarget): Promise<SshKeyListing> {
  const sshDir = join(homedir(), ".ssh");
  if (!existsSync(sshDir)) return { status: "no-dir", dir: sshDir, keys: [] };

  // Fingerprints of the keys loaded in the agent, asked of the SAME channel ensureAgent
  // would pick (findReachableAgent), so a stale SSH_AUTH_SOCK beside a live Windows
  // agent does not mark every key "not loaded". Nothing is started here.
  const loadedFingerprints = new Set<string>();
  const search = await findReachableAgent(host, target);
  for (const line of search.channel?.agent.keys ?? []) {
    const match = line.match(/(\S+:\S+)/);
    if (match) loadedFingerprints.add(match[1]);
  }

  let candidates: PrivateKeyCandidate[];
  try {
    // The fd-based scan shared with checkSshKeys (diagnose.ts).
    candidates = scanPrivateKeyFiles(sshDir);
  } catch (e) {
    // Distinct from "the directory is empty": EACCES on ~/.ssh, or a plain file sitting
    // where the directory should be (ENOTDIR). Neither is fixed by generating a key, so
    // the reason travels back to the caller instead of being flattened into [].
    return { status: "unreadable", dir: sshDir, keys: [], reason: e instanceof Error ? e.message : String(e) };
  }

  // One ssh-keygen per key, all at once: they are independent, and Promise.all keeps the
  // scan's order. ONE call per key yields both the fingerprint and the authoritative type.
  // ssh-keygen takes the path, so a swap after the scan can only skew those two.
  const keys = await Promise.all(
    candidates.map(async ({ name, path, content }): Promise<KeyInfo> => {
      let fingerprint: string | undefined;
      let type: string | null = null;
      const { stdout: fpOut, ok: fpOk } = await runArgsAsync("ssh-keygen", ["-lf", path]);
      if (fpOk) {
        fingerprint = fpOut.match(/(\S+:\S+)/)?.[1];
        type = keyTypeFromFingerprint(fpOut);
      }
      const loadedInAgent = fingerprint ? loadedFingerprints.has(fingerprint) : false;
      return { name, path, type: type ?? guessKeyType(path, name, content), fingerprint, loadedInAgent };
    }),
  );

  return search.configCaveat !== undefined
    ? { status: "ok", dir: sshDir, keys, caveat: search.configCaveat }
    : { status: "ok", dir: sshDir, keys };
}

/** `host` / `target`: as for ensureAgent -- the key goes into the agent its ssh_config IdentityAgent names. */
export async function loadKey(
  keyPath: string,
  host?: string,
  target?: SshGTarget,
): Promise<{ status: "ok" | "error"; message: string }> {
  // Ensure agent is running first
  const { agent, env: agentEnv, caveat, sshAdd } = await ensureAgentChannel(host, target);
  if (!agent.reachable) {
    return { status: "error", message: agent.message };
  }

  // Resolve ~ to home directory
  const resolved = expandTilde(keyPath, homedir());

  if (!existsSync(resolved)) {
    return { status: "error", message: `Key not found: ${resolved}` };
  }

  // Through the channel ensureAgent validated, not the inherited env: on Windows with
  // a stale SSH_AUTH_SOCK that is the named pipe, which the inherited value misses.
  //
  // `--` ends option parsing, so a relative path such as "-D" is a file, not ssh-add's
  // "delete every identity" (accepted by Windows' OpenSSH_for_Windows_9.5 ssh-add and
  // Git for Windows' MSYS one alike). SSH_ASKPASS_REQUIRE=never (OpenSSH >= 8.4) stops
  // a passphrased key from launching a GUI askpass, which would sit on screen past
  // runArgsAsync's timeout; with no askpass ssh-add reads the passphrase from stdin, which
  // runArgsAsync closes empty, so it fails at once (measured on MSYS ssh-add: exit 1, the
  // output only "Enter passphrase for <path>: ").
  const { stdout, ok } = await runArgsAsync(sshAdd ?? "ssh-add", ["--", resolved], {
    env: { ...agentEnv, SSH_ASKPASS_REQUIRE: "never" },
  });
  if (ok) {
    return { status: "ok", message: caveat ? `Key loaded: ${resolved}. ${caveat}` : `Key loaded: ${resolved}` };
  }

  // Permissions check first: ssh-add prints "Permissions ... are too open" /
  // "UNPROTECTED PRIVATE KEY" / "This private key will be ignored" -- none of
  // which contain "passphrase". Match on those phrases directly so a too-open
  // key surfaces a chmod hint instead of the generic "Failed to load key".
  if (stdout.includes("UNPROTECTED PRIVATE KEY") || stdout.includes("too open") || stdout.includes("bad permissions")) {
    return {
      status: "error",
      message: `Key ${resolved} has too-open permissions. Fix: ${tightenKeyCommand(resolved)}`,
    };
  }

  // The tool never prompts (see above), so the only way in is the user's own terminal.
  // The command keeps `--` for a dash path so pasting it cannot run an option.
  const arg = /\s/.test(resolved) ? `"${resolved}"` : resolved;
  const manual = resolved.startsWith("-") ? `ssh-add -- ${arg}` : `ssh-add ${arg}`;

  // SSH_ASKPASS_REQUIRE=never does not reach stdin first: OpenSSH's readpassphrase()
  // opens /dev/tty before it, so on POSIX a server that still has a controlling
  // terminal prompts THERE, outside the captured output, and runArgsAsync kills ssh-add at
  // its timeout with nothing to match. A plain key load is local and instant, so a
  // timeout is far more likely that hidden prompt than anything else; say so.
  if (stdout.includes("timed out after")) {
    return {
      status: "error",
      message: `ssh-add did not finish loading ${resolved} and was killed. A key that needs a passphrase can do this (ssh-add waits for it on a terminal ssh_key_load cannot type into). Run this yourself in a terminal: ${manual}`,
    };
  }

  if (stdout.includes("passphrase") || stdout.includes("incorrect")) {
    return {
      status: "error",
      message: `Key ${resolved} requires a passphrase, and ssh_key_load cannot enter a passphrase (it never prompts). Run this yourself in a terminal: ${manual}`,
    };
  }

  return { status: "error", message: `Failed to load key: ${stdout}` };
}

// The remedy for a key ssh-add refuses as too open. On Windows that check is an NTFS ACL
// check (Win32-OpenSSH: only the owner, SYSTEM and Administrators may have access), which
// chmod cannot change -- PowerShell and cmd have no chmod, and Git Bash's leaves the ACL
// as it was. Dropping the inherited entries and granting the current user read access is
// the fix; the PowerShell spelling, like WINDOWS_AGENT_START_COMMAND.
function tightenKeyCommand(path: string): string {
  if (process.platform === "win32") {
    return `icacls "${path}" /inheritance:r /grant:r "$($env:USERNAME):(R)" (in PowerShell)`;
  }
  return `chmod 600 ${/\s/.test(path) ? `"${path}"` : path}`;
}

// configLookup lives in diagnose.ts (diagnose() needs it, and diagnose.ts cannot import
// this module back); re-exported so its public home is unchanged.
export { type ConfigLookupResult, configLookup } from "./diagnose.js";

type KnownHostRemoval = { result: "removed" | "absent" | "failed"; output: string };

// `ssh-keygen -R <target>` EXITS 0 whether or not the target was in known_hosts,
// so branching on the exit code alone claimed "Removed old host key" on every
// first-time host -- a removal that did not happen. Classify on the output text.
//
// Which stream carries what is load-bearing here. Probed on OpenSSH_10.2p1:
//   hit  -> STDOUT: "# Host <t> found: line N" (one per hit) + "<path> updated."
//   miss -> STDERR: "Host <t> not found in <path>"   (stdout is EMPTY)
// Both exit 0; only a real error (e.g. "Cannot stat <path>: No such file or
// directory") exits non-zero. `runArgsAsync` merges stderr into `stdout` ONLY on its
// failure path -- on a zero exit it returns stdout alone and DISCARDS stderr.
// Since this function returns early on !ok, it classifies exclusively on the
// zero-exit path, which is precisely where stderr is gone. So the miss marker is
// not visible here at all on this OpenSSH, and testing for its ABSENCE would
// report "removed" for every miss -- reinstating the very bug above.
//
// Therefore classify POSITIVELY on the hit markers and FAIL CLOSED: no hit
// marker means "absent" (under-claim), never "removed" (over-claim). That is
// correct whichever stream a given OpenSSH build uses for the miss line.
//
// Both markers are anchored so `target` cannot forge them, and both need a SPACE
// (" found: line N", " updated."). Every target passed here is whitespace-free: an
// isValidHostname host ([a-zA-Z0-9._-]), its knownHostsTargets spelling (which adds
// only brackets, colons and digits: `[::1]`, `[host]:2222`), or a HostKeyAlias that
// passed knownHostsAliasName (one word, no whitespace). That whitespace rule is the
// invariant this depends on -- relaxing either validator to admit a space would let a
// target forge a "removed" result.
const KEYGEN_REMOVED = [/(?:^|\s)found: line \d+/m, / updated\.$/m];

// A known_hosts file that does not exist at all is not a failure -- there is simply
// nothing to remove, which is the normal state on a fresh machine. Probed on
// OpenSSH_10.2p1: that case exits 255 with "Cannot stat <path>: No such file or
// directory", so without this it lands in the `!ok` branch below and a first-time
// host reports "Could not remove existing host key ..." even though the overall
// operation succeeded. Matched loosely (any "Cannot stat" + not-found) because the
// path in the message is the user's, and locale may reword the errno string.
const KEYGEN_NO_FILE = /Cannot stat .*No such file or directory/s;

// `file` is the known_hosts file to edit; omitted (or implicit) keeps ssh-keygen's own
// default, the argv this always used.
async function removeKnownHostEntry(target: string, file?: KnownHostsFile): Promise<KnownHostRemoval> {
  const args = file === undefined || file.implicit ? ["-R", target] : ["-R", target, "-f", file.path];
  const { stdout, ok } = await runArgsAsync("ssh-keygen", args);
  if (!ok) {
    return KEYGEN_NO_FILE.test(stdout) ? { result: "absent", output: stdout } : { result: "failed", output: stdout };
  }
  if (KEYGEN_REMOVED.some((re) => re.test(stdout))) return { result: "removed", output: stdout };
  return { result: "absent", output: stdout };
}

// Turns a removal outcome into an action line that states what actually happened.
function describeRemoval(target: string, removal: KnownHostRemoval): string {
  switch (removal.result) {
    case "removed":
      return `Removed old host key for ${target}`;
    case "absent":
      return `No existing host key for ${target} (nothing to remove)`;
    default:
      return `Could not remove existing host key for ${target}: ${removal.output || "ssh-keygen failed"}`;
  }
}

// The stale `entry` in every file AFTER the first UserKnownHostsFile (the one
// fixKnownHosts already edited). OpenSSH and the verifier accept a match from ANY file,
// so a stale line left in a later user file stayed trusted beside the fresh key, and
// the fix disagreed with the per-file removal diagnose() / ssh_git_check print
// (staleEntryFiles). A later USER file is edited here; a GlobalKnownHostsFile is never
// written by this tool (it needs root), so its line is reported with the privileged
// removal instead. Nothing (no ssh -G file list) -> no extra lines, as before.
async function removeFromLaterFiles(entry: string, target: ScanTarget): Promise<string[]> {
  const files = target.knownHostsFiles;
  if (files === undefined) return [];
  const found = await staleEntryFiles(entry, { user: files.user.slice(1), global: files.global });
  const actions: string[] = [];
  for (const file of found.filter((f) => f.global !== true)) {
    const removal = await removeKnownHostEntry(entry, file);
    if (removal.result !== "absent") actions.push(`${describeRemoval(entry, removal)} from ${file.path}`);
  }
  const global = found.filter((f) => f.global === true);
  if (global.length > 0) {
    const { global: steps } = removeEntrySteps(entry, process.platform, undefined, global);
    const how = process.platform === "win32" ? "from an elevated PowerShell" : "as root";
    actions.push(
      `${entry} is also pinned in the system-wide known_hosts file ${global.map((f) => f.path).join(", ")}, which this tool does not edit; that key stays trusted until it is removed ${how}: ${steps}`,
    );
  }
  return actions;
}

export async function fixKnownHosts(
  host: string,
  port?: number,
): Promise<{ status: "ok" | "error"; message: string; actions: string[] }> {
  if (!isValidHostname(host)) {
    return { status: "error", message: `Invalid hostname: "${host}"`, actions: [] };
  }

  const actions: string[] = [];
  // ssh-keyscan and ssh-keygen do not read ssh_config, so both halves work on the
  // `ssh -G`-resolved HostName and Port. Scanning the alias at :22 pinned a key under
  // a name and port ssh_exec never looks up, for a host it never dials.
  const target = await resolveScanTarget(host, port);
  const label = target.fromConfig ? `${host} (${target.host}:${target.port})` : host;

  // The file OpenSSH itself would record a key in: the FIRST UserKnownHostsFile (it
  // never writes known_hosts2 or a global file), from the same `ssh -G` answer. Without
  // one, ~/.ssh/known_hosts, the file this tool always wrote.
  const userFiles = target.knownHostsFiles?.user;
  if (userFiles !== undefined && userFiles.length === 0) {
    return {
      status: "error",
      message: `ssh_config sets UserKnownHostsFile none for ${label}, so there is no known_hosts file to record its key in. known_hosts was left unchanged.`,
      actions,
    };
  }
  const writeFile = userFiles?.[0];
  // Under a HostKeyAlias, OpenSSH and ssh_exec look the host up under the alias ONLY,
  // bare whatever the port, so that is the entry to replace and the name to record.
  // Gated by knownHostsAliasName, the same check the verifier and checkKnownHosts use,
  // so `[ex.com]:2222` or `::1` (both verified under the alias) can be refreshed too.
  const alias = target.hostKeyAlias;
  if (alias !== undefined && knownHostsAliasName(alias) === null) {
    return {
      status: "error",
      message: `${host}'s HostKeyAlias "${alias}" cannot be written to known_hosts safely (it must be one word of printable ASCII, not starting with - # @ | or !, with no comma). known_hosts was left unchanged.`,
      actions,
    };
  }

  // SCAN FIRST, remove second. Removing first meant a failed scan (host briefly
  // unreachable, a DNS blip, no ssh-keyscan) returned an error with the old key
  // already deleted -- and since an unknown host is accepted unverified, a host that
  // had MITM protection silently lost it. Nothing in known_hosts changes unless a
  // replacement key is in hand.
  //
  // ssh-keyscan takes the address BARE and writes the canonical spelling itself
  // (`host` at :22, `[host]:port` otherwise) -- which is exactly what the `-R`
  // target below looks for, so the two halves stay in agreement.
  const scanHost = unbracketHost(target.host);
  const scanArgs = target.port !== 22 ? ["-H", "-p", String(target.port), scanHost] : ["-H", scanHost];
  const { stdout: scanOut, ok: scanOk } = await runArgsAsync("ssh-keyscan", scanArgs);
  // Key lines only. ssh-keyscan writes its `# host:port SSH-2.0-...` banner comments to
  // STDOUT too (measured on OpenSSH_10.6p2), so a scan that got a banner but no key can
  // exit 0 (on a build that does not fail on "no keys") with a non-empty stdout. The
  // guard used to test stdout alone, removed the old key, appended nothing and reported
  // "Host key refreshed" -- the pin, and its MITM protection, silently gone. So the
  // scan counts only if it produced at least one key line, decided BEFORE any removal.
  // ssh-keyscan names what it scanned (hashed, with -H); under a HostKeyAlias each line's
  // host field becomes the alias, the only name that entry is ever looked up by.
  const lines = scanOk
    ? scanOut
        .trim()
        .split(/\r?\n/)
        .filter((l) => l.trim() !== "" && !l.startsWith("#"))
        .map((l) => (alias !== undefined ? l.replace(/^\S+/, alias) : l))
    : [];
  if (lines.length === 0) {
    return {
      status: "error",
      message: `Could not scan host key for ${label}. Host may be unreachable. known_hosts was left unchanged.`,
      actions,
    };
  }

  // Delegate target spelling to knownHostsTargets (ssh.ts) rather than building
  // `[${host}]:${port}` here. That template was wrong for IPv6 in BOTH directions,
  // probed against OpenSSH_10.2p1 with a seeded known_hosts:
  //   `ssh-keygen -R '[::1]'`        -> "not found", exit 0, removes NOTHING
  //   `ssh-keygen -R '[[::1]]:2222'` -> "not found", exit 0, removes NOTHING
  //   `ssh-keygen -R '::1'` / `-R '[::1]:2222'` -> both remove the entry
  // Because the removal silently no-opped while the ssh-keyscan half still APPENDED
  // a fresh key, ssh_known_hosts_fix left the stale IPv6 key in the file next to the
  // new one -- and buildHostVerifier (ssh.ts) accepts if ANY known key matches, so
  // the key this tool exists to retire stayed trusted.
  //
  // Only the FIRST target: the entry for this exact port. On a non-default port
  // knownHostsTargets also lists the bare (port-22) spelling for LOOKUP, but that
  // entry belongs to port 22, which this scan did not cover -- removing it would
  // drop port 22's pin with no replacement.
  const [entry] = alias !== undefined ? [alias] : knownHostsTargets(target.host, target.port);
  actions.push(describeRemoval(entry, await removeKnownHostEntry(entry, writeFile)));
  actions.push(...(await removeFromLaterFiles(entry, target)));

  // The alias's entry for the same port, when ssh_config renamed the host. ssh_exec's
  // verifier consults the alias as well as the resolved name and accepts a key that
  // matches EITHER, so an old key recorded under `web` (what this tool wrote before it
  // resolved aliases) stayed trusted beside the fresh one. Same port-qualified spelling
  // and the same scan-first rule as above; an absent alias entry is not worth a line.
  // Not under a HostKeyAlias: the verifier then reads the HostKeyAlias entry alone.
  if (target.host !== host && alias === undefined) {
    const [aliasEntry] = knownHostsTargets(host, target.port);
    const removal =
      aliasEntry !== undefined && aliasEntry !== entry ? await removeKnownHostEntry(aliasEntry, writeFile) : null;
    if (removal && removal.result !== "absent") {
      actions.push(
        `${describeRemoval(aliasEntry, removal)}${removal.result === "removed" ? " (the ssh_config alias)" : ""}`,
      );
    }
    if (aliasEntry !== undefined && aliasEntry !== entry) {
      actions.push(...(await removeFromLaterFiles(aliasEntry, target)));
    }
  }

  try {
    const knownHostsPath =
      writeFile === undefined || writeFile.implicit ? join(homedir(), ".ssh", "known_hosts") : writeFile.path;
    const text = `\n${lines.join("\n")}\n`;
    try {
      appendFileSync(knownHostsPath, text);
    } catch (e: unknown) {
      // appendFileSync creates the file but not its directory: on a fresh machine with
      // no ~/.ssh (or a UserKnownHostsFile in a missing directory) the write threw
      // ENOENT and the host could never be pinned through this tool. Create the
      // directory (0o700, what ssh-keygen gives ~/.ssh) and write once more; any other
      // error, or a second failure, is reported below.
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") throw e;
      mkdirSync(dirname(knownHostsPath), { recursive: true, mode: 0o700 });
      appendFileSync(knownHostsPath, text);
    }
    actions.push(`Added new host key for ${label}`);
    return { status: "ok", message: `Host key refreshed for ${label}`, actions };
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    return { status: "error", message: `Scanned key but failed to write known_hosts: ${msg}`, actions };
  }
}

// A git-host SSH user: letters, digits, dot and underscore, with hyphens after the
// first character. A leading '-' would otherwise be read by ssh as an option.
const VALID_GIT_USER = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;

// Strips sentence punctuation that a greeting glues onto the name
// ("logged in as jeffy." -> "jeffy").
const trimName = (name: string | undefined): string | undefined => name?.replace(/[.,;:!?]+$/, "") || undefined;

type GitSshResult = { status: "ok" | "error"; message: string; authenticatedAs?: string };

/**
 * `configDirs` is where the generated -F file may go (runIsolatedSsh); injectable so a
 * test can take the no-file path.
 */
export async function checkGitSsh(
  host = "github.com",
  user = "git",
  configDirs?: readonly string[],
): Promise<GitSshResult> {
  if (!isValidHostname(host)) {
    return { status: "error", message: `Invalid hostname: "${host}"` };
  }
  if (!VALID_GIT_USER.test(user)) {
    return { status: "error", message: `Invalid user: "${user}"` };
  }

  // ssh -T git@github.com returns exit code 1 even on success, and output goes to stderr
  // runArgsAsync captures both. `--` ends option parsing before the target, as in
  // probeSshConnection.
  //
  // Run with the diagnostic probe's known_hosts isolation (runIsolatedSsh, diagnose.ts):
  // its options (ConnectTimeout=5, BatchMode, StrictHostKeyChecking accept-new -- yes
  // under SSH_MCP_STRICT_HOSTKEYS -- a /dev/null-first UserKnownHostsFile and the
  // target's global files (probeKnownHostsFiles), UpdateHostKeys=no) plus the generated -F file that
  // carries them to a ProxyJump hop. A plain `ssh -T` ran under the operator's
  // ssh_config, where `StrictHostKeyChecking accept-new` pinned github.com into
  // ~/.ssh/known_hosts and a default UpdateHostKeys could rewrite entries;
  // ssh_known_hosts_fix is the only tool that writes the file.
  //
  // The target is resolved first (one `ssh -G`, carrying the probe's login so a `Match
  // user git` block resolves as it does for the probe): ssh verifies against the
  // known_hosts files ssh -G names for it, the files the advice below works on.
  //
  // `known.disableCommand` switches off a KnownHostsCommand the target's ssh -G named, in
  // the -o flags as in the -F file (without a -F file the flags are all there is), as
  // probeSshConnection does. `{ user }` is the login `ssh -T user@host` dials as, so the
  // unisolated-hop note's `ssh -G` sees the ProxyJump a `Match user` block sets for it.
  const target = await resolveScanTarget(host, undefined, user);
  const { stdout: text, note } = await runIsolatedSsh(
    host,
    (strict, cfg, known) => [
      "-T",
      ...probeIsolationArgs(known.user, strict, cfg, known.global, known.disableCommand === true),
      "--",
      `${user}@${host}`,
    ],
    configDirs,
    target.knownHostsFiles,
    { user },
  );
  return withProbeNote(await gitSshResult(host, text, target), note);
}

async function gitSshResult(host: string, text: string, target: ScanTarget): Promise<GitSshResult> {
  // GitHub: "Hi username! You've successfully authenticated..."
  // GitLab: "Welcome to GitLab, @username!"
  // Bitbucket: "logged in as username."
  if (
    text.includes("successfully authenticated") ||
    text.includes("Welcome to GitLab") ||
    text.includes("logged in as")
  ) {
    // "logged in as" is tried before the @-form: the @-form is loose enough that a
    // banner such as "Contact @ops-team!" would otherwise be taken for the user.
    const userMatch = text.match(/Hi (\S+)!/) || text.match(/logged in as (\S+)/) || text.match(/@(\S+)!/);
    const authenticatedAs = trimName(userMatch?.[1]);
    return {
      status: "ok",
      message: `Git SSH authentication to ${host} succeeded${authenticatedAs ? ` as ${authenticatedAs}` : ""}`,
      authenticatedAs,
    };
  }

  // Failures share classifySshProbe (diagnose.ts) with ssh_test / ssh_diagnose, so
  // the three probes cannot drift apart; only the wording here is git-specific.
  // The known_hosts advice needs the name and port ssh actually dialed (an ssh_config
  // alias such as `Host github.com / HostName ssh.github.com / Port 443`), which
  // ssh-keyscan and ssh-keygen do not resolve themselves: `target`, which checkGitSsh
  // resolved with the probe's login before probing.
  switch (classifySshProbe(false, text)) {
    case "host-key-unknown": {
      // With accept-new an unknown host is accepted (and the key discarded), so this is
      // SSH_MCP_STRICT_HOSTKEYS refusing an unpinned host -- the target, or a name
      // OpenSSH looked up instead (a ProxyJump hop, a HostKeyAlias). Same notes as
      // ssh_test (connectionResult below) and diagnose's connectivity check.
      const files = target.knownHostsFiles;
      const alias = target.hostKeyAlias;
      const other = otherHostRefusalNote(host, target.host, target.port, text, alias, firstUserKnownHostsFile(files));
      if (other) return { status: "error", message: other };
      // The files ssh -G named for this host: the notes look the entries up there, and
      // the advice appends to the first (the file ssh_known_hosts_fix writes). Both notes
      // are about HostName spellings, which a HostKeyAlias replaces outright.
      const pinNote =
        alias !== undefined
          ? null
          : ((await portPinnedOnlyAt22Note(target.host, target.port, text, files)) ??
            (await aliasOnlyPinNote(host, target.host, target.port, text, files)));
      if (pinNote) return { status: "error", message: pinNote };
      return {
        status: "error",
        message: `Host key verification failed for ${host}: it is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on, so it is refused. To pin it: ${pinHostKeyCommand(target, host)}`,
      };
    }
    case "host-key-mismatch": {
      // accept-new refuses a key that differs from the pinned one; nothing was written.
      // The refusal may name a ProxyJump hop or a HostKeyAlias rather than the target.
      // Pin into the first UserKnownHostsFile; remove from the file(s) the stale entry is in.
      const file = firstUserKnownHostsFile(target.knownHostsFiles);
      const alias = target.hostKeyAlias;
      const removeFrom = await staleKeyFiles(target.host, target.port, text, alias, target.knownHostsFiles);
      const other = otherHostKeyChangeNote(host, target.host, target.port, text, undefined, alias, file, removeFrom);
      if (other) return { status: "error", message: other };
      // The target's own entry: under a HostKeyAlias that is the alias (see diagnose.ts).
      const fix =
        alias !== undefined
          ? replaceHostKeyAliasCommand(alias, target.host, target.port, host, undefined, file, removeFrom)
          : replaceHostKeyCommand(target.host, target.port, undefined, file, removeFrom);
      return {
        status: "error",
        message: `Host key verification failed for ${host}: the key it presented does not match the one pinned in known_hosts (the key changed, or something is intercepting the connection). Nothing was written to known_hosts. If the change is expected: ${fix}`,
      };
    }
    case "permission-denied":
      return {
        status: "error",
        message: `Permission denied for ${host}. Either no key is loaded in the agent or your key isn't registered with ${host}. Run ssh_key_list to check, then ssh_key_load if needed.`,
      };
    case "connection-refused":
      return { status: "error", message: `Connection refused by ${host}. SSH may not be available on this host.` };
    case "timed-out":
      return { status: "error", message: `Connection to ${host} timed out. Check your network or firewall.` };
    case "dns-failure":
      return { status: "error", message: `Could not resolve hostname "${host}". Check DNS or spelling.` };
    default:
      return {
        status: "error",
        message: `Git SSH check for ${host}: ${text || "no response (agent may not be running)"}`,
      };
  }
}

export async function testConnection(
  host: string,
  explicitPort?: number,
): Promise<{ status: "ok" | "warning" | "error"; message: string }> {
  if (!isValidHostname(host)) {
    return { status: "error", message: `Invalid hostname: "${host}"` };
  }

  // The probe command and its error classification are shared with
  // checkConnectivity in diagnose.ts -- the two used to carry independent copies of
  // the same ~40 lines. Only the wording and the elapsed-ms timing below are
  // specific to this tool.
  //
  // The probe gets only the caller's port (none -> ssh applies ssh_config's Port);
  // `port` below is the effective one, for the wording, and `target` is what the
  // known_hosts lookup needs, since ssh-keygen does not read ssh_config. It is resolved
  // (one `ssh -G`) BEFORE the probe: ssh verifies against the known_hosts files ssh -G
  // names for the host, the same files the verifier reads and the advice works on.
  // Only the elapsed time is the probe's own.
  const target = await resolveScanTarget(host, explicitPort);
  const { outcome, output, elapsedMs, note } = await probeSshConnection(
    host,
    explicitPort,
    undefined,
    target.knownHostsFiles,
  );
  return withProbeNote(await connectionResult(host, explicitPort, outcome, output, elapsedMs, target), note);
}

async function connectionResult(
  host: string,
  explicitPort: number | undefined,
  outcome: SshProbeOutcome,
  output: string,
  elapsedMs: number,
  resolved: ScanTarget,
): Promise<{ status: "ok" | "warning" | "error"; message: string }> {
  const port = explicitPort ?? resolved.port;

  switch (outcome) {
    case "ok":
      return { status: "ok", message: `Connected to ${host}:${port} in ${elapsedMs}ms` };
    case "permission-denied":
      return {
        status: "error",
        message: `Authentication failed to ${host}:${port} (${elapsedMs}ms). Key not authorized. Check: ssh-add -l, verify correct username, verify key is in remote authorized_keys.`,
      };
    case "connection-refused":
      return {
        status: "error",
        message: `Connection refused at ${host}:${port}. SSH server not running or port blocked.`,
      };
    case "timed-out":
      return { status: "error", message: `Connection timed out to ${host}:${port}. Host down or firewall blocking.` };
    case "host-key-unknown": {
      // Shared with checkConnectivity: a host pinned only by its bare (port-22) entry
      // is refused here but accepted by ssh_exec when the key matches that entry.
      // Then an alias pinned under the alias only (aliasOnlyPinNote, diagnose.ts). First,
      // a refusal that names another host (a ProxyJump hop, a HostKeyAlias) is about
      // that host, so neither note -- nor "pin <host>" -- applies.
      const { host: resolvedHost, knownHostsFiles, hostKeyAlias } = resolved;
      const other = otherHostRefusalNote(
        host,
        resolvedHost,
        port,
        output,
        hostKeyAlias,
        firstUserKnownHostsFile(knownHostsFiles),
      );
      if (other) return { status: "error", message: other };
      // Both notes are about HostName spellings, which a HostKeyAlias replaces outright.
      const note =
        hostKeyAlias !== undefined
          ? null
          : ((await portPinnedOnlyAt22Note(resolvedHost, port, output, knownHostsFiles)) ??
            (await aliasOnlyPinNote(host, resolvedHost, port, output, knownHostsFiles)));
      if (note) return { status: "error", message: note };
      return {
        status: "error",
        message: `${host}:${port} is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on, so it is refused. Pin it with ssh_known_hosts_fix.`,
      };
    }
    case "host-key-mismatch": {
      // A changed key on a ProxyJump hop or under a HostKeyAlias is about that name, and
      // ssh_known_hosts_fix on the target would not touch it.
      // The target's own changed key -- its HostKeyAlias included, the one name OpenSSH
      // looks it up under -- keeps the ssh_known_hosts_fix wording: that tool replaces
      // the alias entry too.
      const { host: resolvedHost, knownHostsFiles, hostKeyAlias } = resolved;
      // The lookup only feeds the hop note's removal, so it runs only for a hop's key.
      const removeFrom =
        otherHostKeyChange(resolvedHost, port, output, hostKeyAlias) !== undefined
          ? await staleKeyFiles(resolvedHost, port, output, hostKeyAlias, knownHostsFiles)
          : [];
      const other = otherHostKeyChangeNote(
        host,
        resolvedHost,
        port,
        output,
        undefined,
        hostKeyAlias,
        firstUserKnownHostsFile(knownHostsFiles),
        removeFrom,
      );
      if (other) return { status: "error", message: other };
      return {
        status: "error",
        message: `Host key mismatch for ${host}. Instance was likely recreated. Fix with ssh_known_hosts_fix.`,
      };
    }
    case "dns-failure":
      return { status: "error", message: `Could not resolve "${host}". Check DNS, /etc/hosts, or SSH config.` };
    default:
      return { status: "error", message: `Connection failed to ${host}:${port}: ${output}` };
  }
}
