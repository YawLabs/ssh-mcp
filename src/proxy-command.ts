import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { lstatSync } from "node:fs";
import { win32 as win32Path } from "node:path";
import { Duplex } from "node:stream";
import { Client, type ConnectConfig } from "ssh2";

// ssh_config ProxyCommand: the connection's byte stream is a local child process's
// stdin/stdout instead of a TCP socket (`ssh -W`, `nc`, `cloudflared access ssh`, the
// AWS SSM plugin). This module owns the child: starting it the way OpenSSH does,
// handing ssh2 a Duplex over its stdio, and killing it -- with its process tree --
// whenever the connection it carries is over, however that happens.
//
// Trust: the command text is the operator's own ssh_config, run with the same trust
// OpenSSH gives it. The only CALLER-influenced text in it is what the %h %n %r %k
// tokens substitute, which `proxyTokenValueIsSafe` vets before it can reach a shell.

/** `code` of every error a ProxyCommand problem raises. Match on this, not the message. */
export const PROXY_COMMAND_ERROR_CODE = "ERR_SSH_MCP_PROXY_COMMAND";

/** How much of the child's stderr an early-exit error quotes. The rest is drained unread. */
export const PROXY_STDERR_MAX_BYTES = 2048;

/**
 * A ProxyCommand that could not be used: refused by configuration (ProxyUseFdpass, a
 * token ssh rejects, an unsafe substituted value), not startable, or exited before
 * the SSH handshake completed. classifySshFailure treats it as a network failure --
 * the server was never reached, so this machine's agent and keys cannot explain it.
 */
export class ProxyCommandError extends Error {
  readonly code = PROXY_COMMAND_ERROR_CODE;
  /** The expanded command, when expansion got that far. */
  readonly command?: string;
  /** The head of the child's stderr, when a child ran. */
  readonly stderr?: string;
  constructor(message: string, options: { command?: string; stderr?: string; cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "ProxyCommandError";
    this.command = options.command;
    this.stderr = options.stderr;
  }
}

export function isProxyCommandError(err: unknown): err is ProxyCommandError {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === PROXY_COMMAND_ERROR_CODE;
}

// Letters and digits of any script (an IDN host, a non-ASCII login), combining marks,
// and `. _ @ : + -`, plus `%` where the caller allows it. `:` and `%` are an IPv6
// literal and its zone id. Everything a POSIX shell or cmd.exe treats as syntax --
// whitespace, quotes, `$`, backticks, `;`, `&`, `|`, `<`, `>`, parentheses, braces, `\`,
// `*`, `?`, `[`, `~`, `#`, `!`, `^` -- is outside the set. This is OpenSSH 9.6's
// CVE-2023-51385 fix (valid_ruser / valid_hostname for values that reach
// ProxyCommand), made an allowlist.
const SAFE_TOKEN_VALUE = /^[\p{L}\p{M}\p{N}._@:+-]+$/u;
const SAFE_TOKEN_VALUE_WITH_PERCENT = /^[\p{L}\p{M}\p{N}._@:%+-]+$/u;
// Windows: ASCII only. Node hands cmd.exe a UTF-16 command line, but a child built for
// the ANSI code page gets its argv through the "best fit" conversion, which maps some
// letters onto shell syntax -- measured: U+02BA (MODIFIER LETTER DOUBLE PRIME, an `Lm`
// letter the set above admits) arrived as `"`, closing a quoted argument cmd.exe had
// already parsed. No allowlist of non-ASCII letters is safe against every code page.
const SAFE_TOKEN_VALUE_ASCII = /^[A-Za-z0-9._@:+-]+$/;

/**
 * True when a value %h / %n / %r / %k substitutes is safe to put in a shell command
 * unquoted. A leading `-` is refused too: `ssh -W %h:%p -l %r jump` with a login of
 * `-oProxyCommand=...` would be an option, not a name. The caller's host already
 * passed isValidSshHost (a subset of this); the username is the gap this closes --
 * nothing else validates it.
 *
 * `%` is refused unless `allowPercent`: cmd.exe (the Windows ProxyCommand shell)
 * expands `%NAME%` BEFORE it parses `&` and `|`, so `%EVIL%` would run whatever an
 * environment variable holds, or at least leak it as a login. Only a POSIX host's
 * IPv6 zone id (`fe80::1%eth0`) has a reason to carry one.
 *
 * `asciiOnly` (every value on Windows) narrows letters and digits to ASCII and never
 * allows `%`; see SAFE_TOKEN_VALUE_ASCII.
 */
export function proxyTokenValueIsSafe(
  value: string,
  options: { allowPercent?: boolean; asciiOnly?: boolean } = {},
): boolean {
  const allowed = options.asciiOnly
    ? SAFE_TOKEN_VALUE_ASCII
    : options.allowPercent
      ? SAFE_TOKEN_VALUE_WITH_PERCENT
      : SAFE_TOKEN_VALUE;
  return allowed.test(value) && !value.startsWith("-");
}

/**
 * Start the command the way OpenSSH does on each platform.
 *
 * POSIX: `$SHELL -c "exec <command>"` (`/bin/sh` when SHELL is unset), exactly as
 * sshconnect.c ssh_proxy_connect does; `exec` makes the command itself the child, so
 * there is no lingering shell. `detached` puts it in its own process group so the
 * whole tree can be signalled at once (killProxyTree), which a command that forks
 * (an SSM plugin, a wrapper script) needs.
 *
 * Windows: the program DIRECTLY when cmd.exe would add nothing (windowsDirectSpawn),
 * else `cmd.exe /d /s /c "<command>"` (Node's `shell: true`). Win32-OpenSSH runs
 * ProxyCommand without a POSIX shell, so `exec` is not prepended, and a command written
 * for it already avoids sh syntax. The process tree is killed with taskkill.
 *
 * Why direct matters: libuv puts every child it spawns in a job object with
 * KILL_ON_JOB_CLOSE | SILENT_BREAKAWAY_OK. A direct child dies with ssh-mcp however
 * ssh-mcp dies -- including TerminateProcess, which is what an MCP client's
 * SIGTERM/SIGKILL escalation is on Windows and which runs no exit hook. Under cmd.exe
 * the relay is cmd's child, silently breaks away from the job, and outlived such a
 * force-kill (measured). The guarantee covers the started program ONLY: because of
 * SILENT_BREAKAWAY_OK, a process IT starts with a plain CreateProcess is outside the job
 * too and can outlive a force-kill (measured with a native relay that starts a child;
 * `aws ssm start-session` starting session-manager-plugin.exe is that shape). A node
 * relay's children happen to die, because node puts them in its own job. The cmd.exe
 * path remains for every command that needs cmd (metacharacters, `%VAR%`, a .bat/.cmd,
 * a builtin) or that we cannot classify.
 */
export function spawnProxyCommand(command: string): ChildProcess {
  if (process.platform === "win32") {
    const direct = windowsDirectSpawn(command);
    if (direct) {
      // windowsVerbatimArguments + argv0: the program receives exactly the command line
      // cmd.exe would have handed it (the program token as written, then the rest of the
      // line), so its own argv parser splits it as it always did -- no re-quoting by Node.
      return spawn(direct.file, direct.args, {
        argv0: direct.argv0,
        windowsVerbatimArguments: true,
        windowsHide: true,
        stdio: "pipe",
      });
    }
    return spawn(command, { shell: true, windowsHide: true, stdio: "pipe" });
  }
  return spawn(process.env.SHELL || "/bin/sh", ["-c", `exec ${command}`], { stdio: "pipe", detached: true });
}

/** How spawnProxyCommand starts a ProxyCommand on Windows without cmd.exe. */
export interface WindowsDirectSpawn {
  /** Absolute path of the .exe / .com cmd.exe would have run. */
  file: string;
  /** The program token exactly as written (quotes included): the child's argv[0] text. */
  argv0: string;
  /** The rest of the line after the token, untrimmed, as one element (empty: nothing follows). */
  args: string[];
}

// cmd.exe builtins: a bare first word naming one runs the builtin, never a program of
// that name on PATH. Matched as a prefix followed by a non-name character too, because
// cmd parses `echo.`, `cd..` and `echo:x` as the builtin (any non-alphanumeric counts,
// conservatively).
const CMD_BUILTINS =
  /^(?:assoc|break|call|cd|chdir|cls|color|copy|date|del|dir|dpath|echo|endlocal|erase|exit|for|ftype|goto|if|keys|md|mkdir|mklink|move|path|pause|popd|prompt|pushd|rd|rem|ren|rename|rmdir|set|setlocal|shift|start|time|title|type|ver|verify|vol)(?![A-Za-z0-9])/i;

// Outside double quotes cmd.exe treats these as syntax: & | < > (operators), ^ (escape),
// ( ) (blocks). Anywhere, quoted or not: % (variable expansion runs before quote
// parsing), ! (delayed expansion, on if the registry enables it -- /d skips only
// AutoRun), CR/LF (line structure), NUL, and U+FEFF (JS `\s` counts it as whitespace,
// cmd does not split on it, so the program token would be read differently).
const CMD_SYNTAX_UNQUOTED = /[&|<>^()]/;
const CMD_SYNTAX_ANYWHERE = /[%!\r\n\0\uFEFF]/;
// The program token as cmd.exe reads it: one bare word, or one double-quoted word
// directly followed by whitespace or the end. Bare: no `/` (cmd reads it as a switch),
// no `, ; =` (cmd's extra token delimiters), no `"` mid-word. Quoted: `/` is fine
// (measured: cmd runs "C:/Program Files/nodejs/node.exe"), the delimiters are refused
// as a precaution (cmd's handling of them inside quotes is not pinned).
const PROGRAM_TOKEN = /^(?:"([^",;=]+)"|([^\s"/,;=]+))(?=\s|$)/;

/**
 * Decide whether a Windows ProxyCommand can run without cmd.exe, and how. Returns null
 * -- use cmd.exe -- unless every check is certain:
 * - no cmd syntax (CMD_SYNTAX_*), balanced quotes, no leading `@`;
 * - the program token parses as cmd.exe parses it (PROGRAM_TOKEN) and is not a builtin;
 * - it resolves, by cmd.exe's own search (the current directory unless
 *   NoDefaultCurrentDirectoryInExePath is set, then PATH; within each directory the name
 *   itself when it has an extension, then each PATHEXT extension in order; a name with
 *   a directory part is looked up only there), to a .exe or .com. A .bat / .cmd needs
 *   cmd (and Node refuses to spawn one without a shell, CVE-2024-27980); any other
 *   extension is ShellExecute'd by cmd; no match is cmd's own "not recognized" error.
 *
 * `fileExists` / `env` / `cwd` are injectable for tests.
 */
export function windowsDirectSpawn(
  command: string,
  options: {
    env?: NodeJS.ProcessEnv;
    cwd?: string;
    fileExists?: (path: string) => boolean;
  } = {},
): WindowsDirectSpawn | null {
  const env = options.env ?? process.env;
  const fileExists = options.fileExists ?? isRegularFileOrLink;
  const line = command.replace(/^[ \t]+/, "");
  if (line === "" || line.startsWith("@")) return null;
  if (CMD_SYNTAX_ANYWHERE.test(line)) return null;
  const segments = line.split('"');
  if (segments.length % 2 === 0) return null; // an unbalanced quote
  // Even-indexed segments are outside quotes.
  if (segments.some((s, i) => i % 2 === 0 && CMD_SYNTAX_UNQUOTED.test(s))) return null;
  const m = PROGRAM_TOKEN.exec(line);
  if (!m) return null;
  const argv0 = m[0];
  const name = m[1] ?? m[2];
  if (name.trim() !== name || name === "") return null;
  const hasDir = /[\\/:]/.test(name);
  if (!hasDir && CMD_BUILTINS.test(name)) return null;
  const file = resolveLikeCmd(name, hasDir, env, options.cwd ?? process.cwd(), fileExists);
  if (!file || !/\.(?:exe|com)$/i.test(file)) return null;
  // cmd.exe hands the program `<token> <rest>`: the token, one added space, then the rest
  // of the line with its own leading whitespace (measured with a program printing
  // GetCommandLineW: `prog a b` arrives as `prog  a b`; a bare `prog` as `prog`). Node
  // builds argv0 + " " + args[0], so passing the rest untrimmed reproduces it byte for byte.
  const after = line.slice(argv0.length);
  return { file, argv0, args: after === "" ? [] : [after] };
}

function isRegularFileOrLink(path: string): boolean {
  try {
    // lstat, not stat: an App Execution Alias (a zero-byte reparse point such as
    // WindowsApps\winget.exe) cannot be opened by stat, but cmd.exe still finds it.
    return !lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function resolveLikeCmd(
  name: string,
  hasDir: boolean,
  env: NodeJS.ProcessEnv,
  cwd: string,
  fileExists: (path: string) => boolean,
): string | null {
  const pathext = (env.PATHEXT || ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC")
    .split(";")
    .map((e) => e.trim())
    .filter((e) => e.startsWith("."));
  const base = win32Path.basename(name);
  const candidates = [...(base.includes(".") ? [name] : []), ...pathext.map((e) => name + e)];
  let dirs: string[];
  if (hasDir) {
    // A relative name with a directory part (`tools\relay`) is found in the current
    // directory, which cmd.exe searches first; without that directory in the search
    // cmd's PATH handling of such a name is not pinned here, so use cmd.
    if (!win32Path.isAbsolute(name) && env.NoDefaultCurrentDirectoryInExePath !== undefined) return null;
    dirs = [""];
  } else {
    dirs = (env.PATH ?? "")
      .split(";")
      .map((d) => d.trim().replace(/^"(.*)"$/, "$1"))
      .filter((d) => d !== "");
    if (env.NoDefaultCurrentDirectoryInExePath === undefined) dirs.unshift(cwd);
  }
  for (const dir of dirs) {
    for (const c of candidates) {
      const full = win32Path.resolve(cwd, dir, c);
      if (fileExists(full)) return full;
    }
  }
  return null;
}

const live = new Set<ChildProcess>();
let exitHookInstalled = false;

// A ProxyCommand child outlives this process unless something kills it: on POSIX it is
// in its own process group (above), so a terminal's signal does not reach it either.
//
// The exit hook is synchronous by necessity, and it is what still runs when the process
// exits before an asynchronous kill (pool drain -> client.end() -> sock 'finish' ->
// killProxyTree) has landed. On Windows, when the command went through cmd.exe (the
// fallback in spawnProxyCommand), the child is cmd.exe and the real command its
// grandchild: child.kill() ends cmd.exe alone and orphans the relay, which then lives on
// unless it happens to exit on stdin EOF (measured: two relays leaked per test run). So
// Windows gets ONE synchronous `taskkill /T /F` naming every child still running -- a
// directly spawned relay included, which /T also rids of any children it started. A child
// Node has already seen exit is skipped: its PID may have been reused (see `kill` below).
// A force-kill of this process (TerminateProcess) runs no hook at all; only a direct
// child, inside libuv's kill-on-close job, is safe from that -- and only the child
// itself, not processes it starts (the job allows silent breakaway).
const EXIT_TASKKILL_TIMEOUT_MS = 5000;

/** Kill every live ProxyCommand tree before returning. The process-exit backstop. */
export function killLiveProxyTreesSync(): void {
  if (process.platform === "win32") {
    const running = [...live].filter((c) => c.pid !== undefined && c.exitCode === null && c.signalCode === null);
    if (running.length === 0) return;
    let treeKilled = false;
    try {
      const r = spawnSync(taskkillPath(), [...running.flatMap((c) => ["/pid", String(c.pid)]), "/T", "/F"], {
        windowsHide: true,
        stdio: "ignore",
        timeout: EXIT_TASKKILL_TIMEOUT_MS,
      });
      treeKilled = !r.error;
    } catch {
      // fall back to the direct children below
    }
    if (!treeKilled) {
      for (const c of running) {
        try {
          c.kill();
        } catch {
          // already gone
        }
      }
    }
    return;
  }
  // POSIX: SIGTERM every group, then SIGKILL whatever is still there. killProxyTree's own
  // escalation is an unref'd timer SIGKILL_AFTER_MS out, and the process is exiting now, so it
  // never fires here: a relay that ignores SIGTERM (SIG_IGN inherited across exec, a wrapper
  // that traps TERM) outlived us in its own process group. This hook is the last moment there
  // is, so the escalation happens in it, after a short synchronous grace for relays that do
  // exit on TERM. The probe cannot tell a reaped-later zombie from a live member (Node reaps
  // on the event loop, which no longer turns), so a group that is really done may still get
  // the SIGKILL -- harmless to a zombie, and the group ID cannot be reused while it exists.
  const signaled: number[] = [];
  for (const c of live) {
    try {
      if (c.pid !== undefined) {
        process.kill(-c.pid, "SIGTERM");
        signaled.push(c.pid);
      } else c.kill();
    } catch {
      // already gone
    }
  }
  if (signaled.length === 0) return;
  sleepSync(EXIT_SIGKILL_GRACE_MS);
  for (const pid of signaled) {
    try {
      process.kill(-pid, 0); // throws ESRCH once the whole group is gone
    } catch {
      continue;
    }
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      // gone in between
    }
  }
}

// How long the POSIX exit backstop lets a SIGTERM'd ProxyCommand group exit on its own
// before it sends SIGKILL. Synchronous (the process is exiting), so kept short.
const EXIT_SIGKILL_GRACE_MS = 100;

function sleepSync(ms: number): void {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    // Atomics.wait unavailable on this thread: escalate without the grace.
  }
}

function taskkillPath(): string {
  return `${process.env.SystemRoot || "C:\\Windows"}\\System32\\taskkill.exe`;
}

function track(child: ChildProcess): void {
  live.add(child);
  if (!exitHookInstalled) {
    exitHookInstalled = true;
    process.once("exit", killLiveProxyTreesSync);
  }
}

const SIGKILL_AFTER_MS = 2000;

/** Kill the child and everything it started. Idempotent, never throws. */
export function killProxyTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined) return; // never started
  if (process.platform === "win32") {
    // child.kill() would end a cmd.exe child and leave the actual command (its child)
    // running; a direct child's own children likewise. /T takes the whole tree either way.
    const taskkill = taskkillPath();
    try {
      spawn(taskkill, ["/pid", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" }).on("error", () => {
        try {
          child.kill();
        } catch {
          // already gone
        }
      });
    } catch {
      try {
        child.kill();
      } catch {
        // already gone
      }
    }
    return;
  }
  const signalGroup = (signal: NodeJS.Signals | 0): boolean => {
    try {
      process.kill(-pid, signal);
      return true;
    } catch {
      return false; // ESRCH: the group is gone
    }
  };
  if (!signalGroup("SIGTERM")) {
    try {
      child.kill("SIGTERM");
    } catch {
      // already gone
    }
    return;
  }
  // A command that ignores SIGTERM (or a wrapper that traps it) still has to go.
  const timer = setTimeout(() => {
    if (signalGroup(0)) signalGroup("SIGKILL");
  }, SIGKILL_AFTER_MS);
  timer.unref();
}

/** Collects the first PROXY_STDERR_MAX_BYTES of stderr and drains the rest unbuffered. */
function captureStderrHead(child: ChildProcess): () => string {
  const chunks: Buffer[] = [];
  let kept = 0;
  let truncated = false;
  child.stderr?.on("data", (chunk: Buffer) => {
    if (kept >= PROXY_STDERR_MAX_BYTES) {
      truncated = true;
      return;
    }
    const take = chunk.subarray(0, PROXY_STDERR_MAX_BYTES - kept);
    chunks.push(take);
    kept += take.length;
    if (take.length < chunk.length) truncated = true;
  });
  return () => {
    const text = Buffer.concat(chunks).toString("utf8").trim();
    return truncated ? `${text}...` : text;
  };
}

// How long a pre-handshake ssh2 error waits for the child to finish exiting, so that a
// child that died (stdout EOF -> "Connection lost before handshake") is reported as the
// ProxyCommand failure it is, with its stderr, rather than as ssh2's symptom.
const CHILD_EXIT_GRACE_MS = 500;

// ssh2 `level`s that only a live server conversation can produce (client.js /
// protocol/kex.js): authentication exhausted, the agent failing mid-auth, and every
// kex/host-key failure. `protocol` (including "Connection lost before handshake"),
// `client-socket` and `client-timeout` can all be the proxy's own death, so they wait.
const SERVER_ANSWER_LEVELS = new Set(["client-authentication", "agent", "handshake"]);

function isServerAnswer(err: unknown): boolean {
  const level = typeof err === "object" && err !== null ? (err as { level?: unknown }).level : undefined;
  return typeof level === "string" && SERVER_ANSWER_LEVELS.has(level);
}

/**
 * True for an error ssh2 emits and then RECOVERS from by trying the next key or method:
 * an agent that failed to connect or sign (`level: "agent"`, followed by tryNextAuth /
 * tryNextAgentKey in ssh2 1.17 lib/client.js), or a local key that failed to sign
 * (`level: "client-authentication"`, "Error signing data with key" / "Error while signing
 * with key", followed by tryNextAuth). ssh2's own terminal auth error, "All configured
 * authentication methods failed", carries the same level and is NOT recoverable: ssh2
 * ends the connection right after it. Same rule as settleConnection's in ssh.ts, which
 * cannot be imported here (ssh.ts imports this module).
 */
export function isRecoverableAuthError(err: unknown): boolean {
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
 * Connect ssh2 over a ProxyCommand child. Resolves with the ready Client; the child is
 * killed when that client closes. Before `ready`, every failure path kills the child:
 * a synchronous throw from `connect()` (ssh2 validates the config there), an ssh2
 * error (handshake, host key, auth -- reported as ssh2's own error, so it is classified
 * as before), the child exiting (a ProxyCommandError quoting the head of its stderr),
 * or the child failing to start at all. A RECOVERABLE ssh2 error (isRecoverableAuthError)
 * settles nothing: ssh2 goes on to the next key and may still reach `ready`.
 */
export function connectViaProxyCommand(connectConfig: ConnectConfig, command: string): Promise<Client> {
  return new Promise((resolve, reject) => {
    let child: ChildProcess;
    try {
      child = spawnProxyCommand(command);
    } catch (err) {
      reject(
        new ProxyCommandError(
          `ProxyCommand ${JSON.stringify(command)} could not be started: ${err instanceof Error ? err.message : String(err)}`,
          { command, cause: err },
        ),
      );
      return;
    }
    track(child);
    const stderrHead = captureStderrHead(child);
    const client = new Client();
    let settled = false;
    let killed = false;
    let exit: { code: number | null; signal: NodeJS.Signals | null } | null = null;

    const kill = () => {
      if (killed) return;
      killed = true;
      // Once Node has reaped the child its PID is free for reuse, and on Windows
      // `taskkill /T /F` by PID would then hit whatever process got it (and that
      // process's tree). Nothing is lost by skipping: taskkill /T walks from the parent
      // PID, so an exited cmd.exe's orphans are out of its reach either way. POSIX still
      // signals: the group ID cannot be reused while any member of the group lives, and
      // a forked relay (the grandchild) can outlive the shell that exec'd it.
      if (exit && process.platform === "win32") return;
      killProxyTree(child);
    };
    const childGone = new Promise<void>((done) => {
      child.once("close", (code: number | null, signal: NodeJS.Signals | null) => {
        exit ??= { code, signal };
        live.delete(child);
        done();
      });
    });
    child.once("exit", (code, signal) => {
      exit ??= { code, signal };
    });

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      kill();
      try {
        client.end();
      } catch {
        // never connected
      }
      reject(err);
    };
    const exitError = (cause?: unknown) => {
      const how = exit?.signal
        ? `was killed by signal ${exit.signal}`
        : `exited with status ${exit?.code ?? "unknown"}`;
      const stderr = stderrHead();
      return new ProxyCommandError(
        `ProxyCommand ${JSON.stringify(command)} ${how} before the SSH handshake completed${
          stderr ? `. Its stderr:\n${stderr}` : " (no stderr output)"
        }`,
        { command, stderr, cause },
      );
    };

    // `on`, not `once`: a later kill() that fails (EPERM, an already-reaped child) also
    // emits 'error', and a second one with no listener would be an uncaught exception.
    // `fail` is idempotent, so every emission after the first is a no-op.
    child.on("error", (err) => {
      fail(
        new ProxyCommandError(`ProxyCommand ${JSON.stringify(command)} could not be started: ${err.message}`, {
          command,
          stderr: stderrHead(),
          cause: err,
        }),
      );
    });
    // Our own kill also lands here, but only after `fail` already settled.
    void childGone.then(() => {
      if (!settled) fail(exitError());
    });
    // Writing to a child that has exited is EPIPE; the exit itself is the error that
    // matters, and the handlers above report it.
    child.stdin?.on("error", () => {});
    // Same for the read side: a pipe error is the child's death, reported above. No
    // stream this module creates may ever emit 'error' without a listener -- in an MCP
    // server that is an uncaught exception and the whole process exits.
    child.stdout?.on("error", () => {});
    child.stderr?.on("error", () => {});

    // Before `ready`, an ssh2 error or close is often the SYMPTOM of the child dying
    // (its stdout EOF is "Connection lost before handshake"), and ssh2 sees the EOF
    // before Node reports the exit. Give the exit a moment to land so the error names
    // the real cause. A child still running after that is fine and ssh2's error is the
    // answer.
    //
    // Except when ssh2's error is the SERVER's answer: an auth failure, a host-key
    // reject, a kex failure. Those prove bytes crossed the proxy both ways, so the
    // proxy is not the cause -- and ssh2 ends the sock right after emitting them
    // (client.js: emit('error') then this.end()), which makes a relay that exits on
    // stdin EOF (`ssh -W`, `nc -q0`, cloudflared) exit 0 inside the grace period.
    // Waiting would swap ssh2's error for a ProxyCommandError, classify it `network`
    // and skip the auth diagnostics. Only an exit observed BEFORE such an error
    // outranks it.
    //
    // An exit seen here is never our own kill: kill() runs only from fail(), which settles
    // first, and after `ready`, which settles too -- so it cannot have run while this is
    // unsettled, and once settled every fail() below is a no-op.
    //
    // A recoverable auth error (an agent key that failed to sign, a cancelled pinentry)
    // is not a failure at all: ssh2 goes on to the next agent key or method and can
    // still reach `ready`, as OpenSSH does. Settling on it reported an auth failure for a
    // connection ssh2 then completed, and killed the relay under it. It is remembered so
    // that, if ssh2's own terminal auth failure follows, the rejection names the specific
    // cause -- the same rule as settleConnection in ssh.ts. A bare close or a non-auth
    // error after it settles as itself: that is the transport, not the agent.
    let recovered: unknown;
    const preReadyFailure = (err: unknown) => {
      if (settled) return;
      if (isRecoverableAuthError(err)) {
        recovered ??= err;
        return;
      }
      if (
        recovered !== undefined &&
        typeof err === "object" &&
        err !== null &&
        (err as { level?: unknown }).level === "client-authentication"
      ) {
        err = recovered;
      }
      if (exit) {
        fail(exitError(err));
        return;
      }
      if (isServerAnswer(err)) {
        fail(err);
        return;
      }
      void Promise.race([childGone, new Promise((r) => setTimeout(r, CHILD_EXIT_GRACE_MS))]).then(() => {
        fail(exit ? exitError(err) : err);
      });
    };
    let ready = false;
    client
      .on("ready", () => {
        if (settled) return;
        settled = true;
        ready = true;
        resolve(client);
      })
      // After ready the pool's own listeners own errors; this one only keeps an error
      // from being unhandled, as connectRaw's does.
      .on("error", preReadyFailure)
      .on("close", () => {
        // Killing here before ready would make our own kill look like the cause.
        if (ready) kill();
        else preReadyFailure(new Error("Connection closed before the SSH handshake completed"));
      });

    if (!child.stdout || !child.stdin) {
      fail(new ProxyCommandError(`ProxyCommand ${JSON.stringify(command)} has no stdio pipes`, { command }));
      return;
    }
    // Node accepts Node streams in the { readable, writable } form at runtime; its
    // typings list only the web-stream shape, hence the cast.
    const sock = Duplex.from({ readable: child.stdout, writable: child.stdin } as unknown as Parameters<
      typeof Duplex.from
    >[0]);
    // ssh2 emits `close` only once the sock has closed BOTH ways, and a proxy that keeps
    // its stdout open after its stdin hits EOF (many relays do) would then never be
    // killed after `client.end()`. ssh2 ending or destroying its side of the sock means
    // it is done with the connection, so that is the moment -- OpenSSH likewise kills
    // the proxy as soon as it is finished with it.
    // ssh2 attaches its own sock 'error' listener inside connect(), but only once its
    // config validation passed: a synchronous throw there (an unparsable or encrypted
    // privateKey without a passphrase) leaves this Duplex with none, and killing the
    // child below makes it emit ERR_STREAM_PREMATURE_CLOSE. A live connection's sock
    // errors still reach ssh2 through its own listener; this one only keeps them from
    // ever being unhandled -- including after ssh2 has finished with the sock.
    sock.on("error", () => {});
    sock.once("finish", () => {
      if (ready) kill();
    });
    sock.once("close", () => {
      if (ready) kill();
    });
    try {
      client.connect({ ...connectConfig, sock });
    } catch (err) {
      fail(err);
      sock.destroy();
    }
  });
}
