import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { diagnose, isValidSshHost, type SshGTarget } from "./diagnose.js";
import {
  checkGitSsh,
  configLookup,
  ensureAgent,
  fixKnownHosts,
  listSshKeysDetailed,
  loadKey,
  testConnection,
} from "./env.js";
import { find, multiExec, serviceStatus, shellQuote, tail } from "./ops.js";
import { enforcePolicy } from "./policy.js";
import { ConnectionPool } from "./pool.js";
import {
  DEFAULT_MAX_READ_BYTES,
  deleteFile,
  downloadFile,
  exec,
  listDir,
  makeDir,
  readFile,
  readFileRange,
  SFTP_TILDE_MESSAGE,
  statFile,
  uploadFile,
  writeFile,
} from "./ssh.js";
import { canonicalSshKeyword, REPEATABLE_SSH_KEYWORDS } from "./ssh-config.js";

const HostSchema = z.string().describe("SSH hostname or IP address");

// Shared refine for SFTP remote paths. SFTP does not expand ~ or resolve
// relative paths through a shell — they land on the server verbatim, relative
// to the SFTP CWD (usually the user's home dir). Absolute paths are unambiguous;
// ~ paths cause ENOENT on most servers. ssh_mkdir is intentionally excluded:
// makeDir (src/ssh.ts) walks path segments itself and handles a CWD-relative
// path, so ssh_mkdir takes SftpMkdirPathSchema below, which refuses only ~.
const AbsoluteRemotePathSchema = z.string().refine((p) => p.startsWith("/"), {
  message: "Path must be absolute (start with /). SFTP does not expand ~ or resolve relative paths through a shell.",
});
// ssh_mkdir's path: absolute or CWD-relative, but never a leading ~, which SFTP would
// otherwise create as a literal "./~" directory. makeDir enforces the same rule for
// library callers; the shared message keeps the two refusals identical.
const SftpMkdirPathSchema = z.string().refine((p) => !p.startsWith("~"), { message: SFTP_TILDE_MESSAGE });
const PortSchema = z.number().int().min(1).max(65535).optional().describe("SSH port (default: 22)");
// ssh_diagnose / ssh_known_hosts_fix / ssh_test resolve an omitted port through
// ~/.ssh/config (as ssh_exec does), so their default is not a flat 22.
const ConfigPortSchema = PortSchema.describe("SSH port (default: the host's Port in ~/.ssh/config, else 22)");
const UsernameSchema = z.string().optional().describe("SSH username (default: current user)");
const KeyPathSchema = z.string().optional().describe("Path to SSH private key");
const PasswordSchema = z
  .string()
  .optional()
  .describe(
    "SSH password. STRONGLY prefer key-based auth (privateKeyPath or ssh-agent). Passwords pass through MCP protocol frames as plaintext and may be logged by the transport or host process.",
  );
// Node's timers hold a signed 32-bit delay: anything above 2^31-1 ms (about 24.8 days)
// becomes 1 ms with a TimeoutOverflowWarning, so exec() tore a command down at once and
// reported "Command timed out after 3000000000ms" to a caller meaning "no real limit".
// Refused here, with a clear schema error, rather than clamped silently.
const MAX_TIMEOUT_MS = 2_147_483_647;
const TimeoutSchema = z
  .number()
  .int()
  .positive()
  .max(MAX_TIMEOUT_MS)
  .optional()
  .describe(
    "Command timeout in milliseconds (default: 30000). Also the longest the call waits for a free connection-pool slot (SSH_MCP_MAX_POOL_SIZE, default 100) before the command starts; the wait and the command are bounded separately. At most 2147483647 (about 24.8 days), the largest delay a Node timer can hold.",
  );

const EnvSchema = z
  .record(z.string(), z.string())
  .optional()
  .describe(
    "Environment variables to set for this command. Injected as a `KEY='value' ...` prefix, so it works regardless of sshd's AcceptEnv config but needs the remote account's login shell to be POSIX-like (sh, bash, dash, ksh, zsh): csh/tcsh (FreeBSD's default for root) and fish reject the prefix, so use plain `env KEY=value cmd` in the command there. VALUES are POSIX-single-quoted, so any byte is safe in a value. KEYS cannot be quoted (a shell assignment prefix requires a bare name), so each key must match /^[A-Za-z_][A-Za-z0-9_]*$/ (the POSIX name grammar) — a key outside that grammar is rejected and the call fails before anything is sent to a host. Command policy is checked against the PREFIXED command, so a `^`-anchored whitelist pattern stops matching once this is set, and while a whitelist is active the call is refused by default because variables such as LD_PRELOAD or PATH change what an allowed command runs.",
  );

const connectionParams = {
  host: HostSchema,
  port: PortSchema,
  username: UsernameSchema,
  privateKeyPath: KeyPathSchema,
  password: PasswordSchema,
};

// The agent tools' optional `host`: the host the caller is about to connect to. When its
// ssh_config IdentityAgent (from `ssh -G`, resolved as ssh_exec resolves it) names a
// socket that answers, that is the agent checked, loaded into, or listed against: the
// connection path offers that agent INSTEAD of $SSH_AUTH_SOCK, never as well
// (resolveAgentSocket, ssh.ts). `username` / `port` are the login and port ssh_exec will
// use, which a `Match user` block or %r / %p in IdentityAgent depends on.
const AgentHostSchema = z
  .string()
  .optional()
  .describe(
    "The host you are about to connect to (optional). If its ~/.ssh/config sets IdentityAgent, that is the only agent SSH connections to it offer (none for `IdentityAgent none`), so that agent is used here; if it does not answer, the SSH_AUTH_SOCK agent (on Windows, the OpenSSH agent service) is used instead and the result notes that connections will not see that agent's keys. Without host, the SSH_AUTH_SOCK agent (on Windows, the OpenSSH agent service) is used.",
  );
const AgentUsernameSchema = z
  .string()
  .optional()
  .describe(
    "With host: the username you will connect as, since a `Match user` block in ~/.ssh/config can set IdentityAgent. Omit it when the connection will give no username.",
  );
const AgentPortSchema = PortSchema.describe(
  "With host: the port you will connect to, since %p in IdentityAgent and a `Match` on it depend on it. Omit it when the connection will give no port.",
);
const agentParams = { host: AgentHostSchema, username: AgentUsernameSchema, port: AgentPortSchema };

type AgentToolError = { content: { type: "text"; text: string }[]; isError: true };
const agentToolError = (text: string): AgentToolError => ({ content: [{ type: "text", text }], isError: true });

/**
 * Validates an agent tool's host / username / port and returns the arguments for
 * ensureAgent / listSshKeysDetailed / loadKey: `[]` with no host, `[host]` with no login
 * or port, else `[host, target]` (the sshGArgs target ssh_exec's resolution uses). Hosts
 * are gated as the connection path gates them (isValidSshHost: a bare IPv6 literal and an
 * IDN connect, so they are accepted), and a leading-dash login is refused as
 * resolveConfig refuses it.
 */
function agentToolArgs(params: {
  host?: string;
  username?: string;
  port?: number;
}): { error: AgentToolError } | { args: [host?: string, target?: SshGTarget] } {
  const { host, username, port } = params;
  if (host === undefined) {
    if (username !== undefined || port !== undefined) {
      return {
        error: agentToolError(
          "`username` and `port` apply only with `host`: they pick the IdentityAgent ~/.ssh/config sets for that host.",
        ),
      };
    }
    return { args: [] };
  }
  if (!isValidSshHost(host)) return { error: agentToolError(`Invalid hostname: "${host}"`) };
  if (username?.startsWith("-")) return { error: agentToolError(`Invalid username: "${username}"`) };
  const target: SshGTarget = {
    ...(username !== undefined ? { user: username } : {}),
    ...(port !== undefined ? { port } : {}),
  };
  return { args: Object.keys(target).length > 0 ? [host, target] : [host] };
}

// The `timeout` default every command-running tool falls back to (see TimeoutSchema).
const DEFAULT_TIMEOUT_MS = 30000;

/**
 * Pool options for a single-host tool: wait for a slot in the shared pool for as long as
 * the tool's own command may run. The pool is shared with ssh_multi_exec, whose workers
 * release and re-acquire a slot within one microtask drain, so a single-host call that
 * failed fast on a full pool was refused for essentially the whole run of any fan-out wider
 * than the cap. Parking makes it next in line instead: the pool wakes it on the very
 * release that would otherwise have gone to the fan-out's next host. Tools with no
 * `timeout` parameter (the SFTP tools) wait the same 30s the others default to.
 */
const poolWait = (timeoutMs: number = DEFAULT_TIMEOUT_MS) => ({ waitForCapacityMs: timeoutMs });

// Appended to every SFTP tool description. Those tools take no `timeout`, so TimeoutSchema's
// note about the pool wait never reaches them; without this a caller would learn of the 30s
// wait only from the error text once it had already been spent.
const SFTP_POOL_WAIT_NOTE = ` If the connection pool is full (SSH_MCP_MAX_POOL_SIZE, default 100), waits up to ${DEFAULT_TIMEOUT_MS / 1000}s for a free slot before starting.`;

// MCP tool annotations. Hints only -- a client must not treat them as a security
// boundary -- but hosts route on them: Yaw MCP picks its no-argument example tool as
// the first one that is readOnlyHint:true, and only falls back to the first
// no-argument tool when none is. Without these that fallback was ssh_agent_ensure,
// which can START an ssh-agent; ssh_key_list only reads ~/.ssh and is the right probe.
//
// READ_ONLY_LOCAL: reads local state only, never the network.
// READ_ONLY_REMOTE: reads (or, for ssh_diagnose, ssh_test and ssh_git_check, probes) a
//   remote host, changes nothing. The probe never writes known_hosts (probeSshConnection,
//   diagnose.ts), and ssh_git_check's `ssh -T` runs with the same isolation
//   (runIsolatedSsh, diagnose.ts).
// DESTRUCTIVE_REMOTE: can overwrite or remove remote data (ssh_write_file, ssh_upload,
//   ssh_delete).
// DESTRUCTIVE_LOCAL: talks to a remote host and can overwrite a LOCAL file (ssh_download).
//   Same hint values as DESTRUCTIVE_REMOTE -- the MCP hints cannot say which side is
//   overwritten -- kept as its own name so the taxonomy says what the tool does.
// ADDITIVE_REMOTE: changes the remote but only adds to it, never overwrites or removes
//   (ssh_mkdir: an existing leaf is an error without `recursive` and left untouched with
//   it -- never replaced).
// ssh_agent_ensure, ssh_key_load and ssh_known_hosts_fix change local state, and the
// exec tools run arbitrary commands, so they are deliberately left unmarked: any
// specific hint would understate what they can do.
const READ_ONLY_LOCAL = { readOnlyHint: true, openWorldHint: false } as const;
const READ_ONLY_REMOTE = { readOnlyHint: true, openWorldHint: true } as const;
const DESTRUCTIVE_REMOTE = { readOnlyHint: false, destructiveHint: true, openWorldHint: true } as const;
const DESTRUCTIVE_LOCAL = { readOnlyHint: false, destructiveHint: true, openWorldHint: true } as const;
const ADDITIVE_REMOTE = { readOnlyHint: false, destructiveHint: false, openWorldHint: true } as const;

/**
 * An SFTP time (seconds since the epoch) as ISO 8601. The attrs carry times only when
 * the server sets the ACMODTIME flag, so ssh2 can hand back undefined, and
 * `new Date(NaN).toISOString()` throws a RangeError that failed the whole ssh_stat
 * call over one missing field. Out-of-range values throw the same way.
 */
export function formatSftpTime(seconds: number | undefined): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "(not reported by the server)";
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? `(out of range: ${seconds})` : date.toISOString();
}

// Standard note appended to every tool description that command policy does NOT cover.
// See the SCOPE LIMIT block in src/policy.ts -- a blacklist is not whole-server coverage,
// and an admin who assumes otherwise leaves remote mutation wide open.
const POLICY_EXEMPT_NOTE =
  " NOT gated by SSH_MCP_COMMAND_WHITELIST / SSH_MCP_COMMAND_BLACKLIST: command policy applies only to the remote command-execution tools (single-host and multi-host), so a blacklist such as `^rm` does NOT block this tool.";

// POSIX portable environment-variable name grammar (IEEE Std 1003.1, "Name"): an initial
// letter or underscore followed by letters, digits, or underscores. Keys are interpolated
// into the remote command as a BARE assignment prefix, so this is the only thing standing
// between an env key and the remote shell.
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Build the `KEY='value' ...` env prefix shared by ssh_exec and ssh_multi_exec. Works on any
 * sshd, unlike ssh2's protocol-level env which most servers reject via AcceptEnv.
 *
 * VALUES are wrapped by shellQuote -- the same POSIX single-quote primitive ops.ts uses for
 * path injection guards -- so any byte sequence in a value is inert on the remote.
 *
 * KEYS get no such protection: a shell assignment prefix requires a bare name, so a key
 * cannot be quoted. Each one is therefore validated against ENV_NAME_PATTERN and a
 * non-conforming key THROWS. Two reasons it throws rather than being dropped: silently
 * dropping it would let the caller believe the variable was set, and the key is a live
 * injection vector -- `{"A=1; reboot #": "x"}` would otherwise emit
 * `A=1; reboot #='x' <command>`, running `reboot` on the remote and swallowing the real
 * command as a comment. It is also a policy bypass, because enforcePolicy only ever sees a
 * string whose command verb looks benign. The throw happens in the handler BEFORE
 * enforcePolicy and before any connection is acquired, so a rejected key never reaches a host.
 *
 * Returns the prefixed command plus whether a prefix was actually applied. Policy is enforced
 * on the PREFIXED string (deliberate, and pinned by src/tests/exec-env-policy.test.ts); the
 * flag lets enforcePolicy explain a whitelist rejection that only happens because of it.
 */
function applyEnvPrefix(
  command: string,
  env: Record<string, string> | undefined,
): { finalCommand: string; envPrefixApplied: boolean } {
  if (!env || Object.keys(env).length === 0) {
    return { finalCommand: command, envPrefixApplied: false };
  }
  const prefix = Object.entries(env)
    .map(([k, v]) => {
      if (!ENV_NAME_PATTERN.test(k)) {
        throw new Error(
          `Invalid environment variable name ${JSON.stringify(k)}: env keys must match ${ENV_NAME_PATTERN.source} (the POSIX name grammar). Values are single-quoted before they reach the remote shell, but a key is emitted as a bare \`KEY=\` assignment and cannot be quoted, so anything outside that grammar is rejected instead of escaped.`,
        );
      }
      return `${k}=${shellQuote(v)}`;
    })
    .join(" ");
  return { finalCommand: `${prefix} ${command}`, envPrefixApplied: true };
}

export function registerTools(server: McpServer, pool?: ConnectionPool) {
  const connectionPool = pool ?? new ConnectionPool();

  server.tool(
    "ssh_exec",
    "Execute a command on a remote host via SSH. The command is interpreted by the remote login shell — pipes, redirects, globs, and other shell metacharacters work as expected. Returns up to three content blocks in this order: the status (`[exit code: N]`, plus the signal and any truncation), then `[stderr]`, then `[stdout]`. Status comes first so a proxy that cuts long results (Yaw MCP keeps about 100 KB) never drops the exit code; for big output, filter or page on the remote (head, tail, grep). A non-zero exit code or a signal kill is NOT flagged isError: the command ran and its status is in the first block, so read the exit code; isError means the call itself failed (connection, policy refusal, timeout). The multi-host tool differs and flags its whole result isError when any host exits non-zero. Use `env` to set environment variables for this call without modifying the command string. Subject to SSH_MCP_COMMAND_WHITELIST / SSH_MCP_COMMAND_BLACKLIST if configured (policy is checked against the env-prefixed command). While a whitelist is active, shell control syntax and leading variable assignments are refused unless the server sets SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX=1. Policy is a best-effort guard rail, not a security boundary.",
    {
      ...connectionParams,
      command: z
        .string()
        .describe("Shell command to execute on the remote host (interpreted by the remote login shell)"),
      env: EnvSchema,
      timeout: TimeoutSchema,
    },
    async ({ command, env, timeout, ...conn }) => {
      const { finalCommand, envPrefixApplied } = applyEnvPrefix(command, env);
      enforcePolicy(finalCommand, { envPrefixApplied });
      const timeoutMs = timeout || DEFAULT_TIMEOUT_MS;
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const result = await exec(client, finalCommand, timeoutMs);
          // Status FIRST, stdout LAST. Each stream may be up to 10 MB, while a proxy in
          // front of this server can keep far less: Yaw MCP caps a result at 100 KB by
          // default, keeping blocks in order and cutting the last one. With stdout first
          // (as this used to be) any command printing more than ~100 KB lost its stderr
          // and its exit code. Ordered this way only the stdout tail is lost.
          const status: string[] = [`[exit code: ${result.code}]`];
          // Surface signal when the channel closed signal-only -- otherwise `code: -1`
          // looks like a generic failure with no hint that the remote was killed.
          if (result.signal) status.push(`[signal: ${result.signal}]`);
          if (result.stdoutTruncated) status.push("[stdout truncated at the byte cap]");
          if (result.stderrTruncated) status.push("[stderr truncated at the byte cap]");
          const content: { type: "text"; text: string }[] = [{ type: "text", text: status.join("\n") }];
          if (result.stderr) content.push({ type: "text", text: `[stderr]\n${result.stderr}` });
          if (result.stdout) content.push({ type: "text", text: `[stdout]\n${result.stdout}` });
          return { content };
        },
        poolWait(timeoutMs),
      );
    },
  );

  server.tool(
    "ssh_read_file",
    `Read a file from a remote host via SFTP. A whole-file read is limited to 10 MB. For a large file -- or behind a proxy that caps results, such as Yaw MCP at about 100 KB -- read it in pages with \`offset\` and \`length\` (bytes): a paged read returns a status block first (\`[bytes A-B of SIZE]\` and the next offset) and then the text.${SFTP_POOL_WAIT_NOTE}`,
    {
      ...connectionParams,
      path: AbsoluteRemotePathSchema.describe("Absolute path to the remote file. Must start with /."),
      offset: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe("Byte offset to start reading at (default 0). Setting offset or length switches to a paged read."),
      length: z
        .number()
        .int()
        .positive()
        .max(DEFAULT_MAX_READ_BYTES)
        .optional()
        .describe(
          "Number of bytes to read (default: the rest of the file, up to 10 MB). Behind Yaw MCP keep it at or under about 90000 so the page is not cut. A page boundary can split a multi-byte UTF-8 character.",
        ),
    },
    READ_ONLY_REMOTE,
    async ({ path, offset, length, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          // No paging argument: the whole-file read, byte-for-byte as before.
          if (offset === undefined && length === undefined) {
            const content = await readFile(client, path);
            return { content: [{ type: "text", text: content }] };
          }
          const requested = length ?? DEFAULT_MAX_READ_BYTES;
          const page = await readFileRange(client, path, offset ?? 0, requested);
          const end = page.offset + page.bytesRead;
          // The position goes FIRST, for the same reason ssh_exec's status does: a proxy
          // that cuts the result cuts the last block, and the caller still learns where
          // to continue from.
          let where: string;
          if (page.size === undefined) {
            // The server reported size 0 (/proc, a device, a FIFO): the size is UNKNOWN,
            // so never claim "of 0". A full page may have more behind it; a short one
            // is the end.
            where =
              page.bytesRead === 0
                ? `[no bytes at offset ${page.offset}: end of file (size not reported)]`
                : page.bytesRead >= requested
                  ? `[bytes ${page.offset}-${end} of unknown size; next offset: ${end}]`
                  : `[bytes ${page.offset}-${end}; end of file]`;
          } else {
            where =
              page.bytesRead === 0
                ? `[no bytes at offset ${page.offset}: the file is ${page.size} bytes]`
                : end < page.size
                  ? `[bytes ${page.offset}-${end} of ${page.size}; next offset: ${end}]`
                  : `[bytes ${page.offset}-${end} of ${page.size}; end of file]`;
          }
          const content: { type: "text"; text: string }[] = [{ type: "text", text: where }];
          if (page.bytesRead > 0) content.push({ type: "text", text: page.text });
          return { content };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_write_file",
    `Write content to a file on a remote host via SFTP. Creates or overwrites the file.${SFTP_POOL_WAIT_NOTE}${POLICY_EXEMPT_NOTE}`,
    {
      ...connectionParams,
      path: AbsoluteRemotePathSchema.describe("Absolute path to the remote file. Must start with /."),
      content: z.string().describe("File content to write"),
    },
    DESTRUCTIVE_REMOTE,
    async ({ path, content, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          await writeFile(client, path, content);
          // Buffer.byteLength, not content.length: a JS string's .length counts UTF-16 code
          // units, so any non-ASCII content (accents, CJK, emoji) under-reports what actually
          // landed on the remote. ssh2's sftp.writeFile encodes a string as utf8 by default,
          // which is what we measure here.
          const bytes = Buffer.byteLength(content, "utf8");
          return { content: [{ type: "text", text: `Wrote ${bytes} bytes to ${path}` }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_upload",
    `Upload a local file to a remote host via SFTP. Reads an arbitrary local file at an agent-chosen \`localPath\` -- any file readable by this process leaves the machine toward the remote host (the mirror direction of a download, which writes an arbitrary local file).${SFTP_POOL_WAIT_NOTE}${POLICY_EXEMPT_NOTE}`,
    {
      ...connectionParams,
      localPath: z.string().describe("Path to the local file to upload"),
      remotePath: AbsoluteRemotePathSchema.describe("Absolute path on the remote host. Must start with /."),
    },
    DESTRUCTIVE_REMOTE,
    async ({ localPath, remotePath, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          await uploadFile(client, localPath, remotePath);
          return { content: [{ type: "text", text: `Uploaded ${localPath} → ${remotePath}` }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_download",
    `Download a file from a remote host to local filesystem via SFTP.${SFTP_POOL_WAIT_NOTE}`,
    {
      ...connectionParams,
      remotePath: AbsoluteRemotePathSchema.describe("Absolute path to the remote file. Must start with /."),
      localPath: z.string().describe("Local path to save the downloaded file"),
    },
    DESTRUCTIVE_LOCAL,
    async ({ remotePath, localPath, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          await downloadFile(client, remotePath, localPath);
          return { content: [{ type: "text", text: `Downloaded ${remotePath} → ${localPath}` }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_ls",
    `List files in a directory on a remote host via SFTP.${SFTP_POOL_WAIT_NOTE}`,
    {
      ...connectionParams,
      path: AbsoluteRemotePathSchema.describe("Absolute path to the remote directory. Must start with /."),
    },
    READ_ONLY_REMOTE,
    async ({ path, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const files = await listDir(client, path);
          // An empty join() is an empty text block, which a caller cannot tell apart from a
          // read that produced nothing at all. Say so explicitly, the way ssh_find does with
          // "No files found." -- and, like ssh_find, do NOT flag it: an empty directory is a
          // legitimate answer to "what is in here?", not a failure.
          if (files.length === 0) {
            return { content: [{ type: "text", text: `Directory is empty: ${path}` }] };
          }
          return { content: [{ type: "text", text: files.join("\n") }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_stat",
    `Get metadata for a file or directory on a remote host via SFTP. Returns size, permissions (octal), uid/gid, mtime/atime, and the path type. Symlinks are reported as \`symlink -> <target kind>\`: the type describes the link itself while size/mode/mtime describe its TARGET. A symlink whose target cannot be resolved (dangling, or a loop) is reported as \`symlink -> (dangling)\` rather than erroring, and its size/mode/owner/times are then the link's own; a target that exists but cannot be read (permission denied) is an error. Use this instead of parsing \`ls -la\` output.${SFTP_POOL_WAIT_NOTE}`,
    {
      ...connectionParams,
      path: AbsoluteRemotePathSchema.describe("Absolute path to the remote file or directory. Must start with /."),
    },
    READ_ONLY_REMOTE,
    async ({ path, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const stats = await statFile(client, path);
          const lines: string[] = [];
          // isSymbolicLink describes the PATH, isFile/isDirectory the TARGET, so a
          // symlink to a directory is legitimately both -- report it as "symlink ->
          // directory" rather than picking one and hiding the other. Checking
          // isDirectory first (as this did) made the symlink half permanently
          // invisible, which is why the flag read as dead.
          // An unresolved target gets its own label: otherwise a dangling link fell through
          // to "other" and read exactly like a link to a socket or device, while the size
          // printed below was the link's own rather than the target's.
          const dangling = stats.isSymbolicLink && stats.targetResolved === false;
          const targetKind = dangling
            ? "(dangling)"
            : stats.isDirectory
              ? "directory"
              : stats.isFile
                ? "file"
                : "other";
          const kind = stats.isSymbolicLink ? `symlink -> ${targetKind}` : targetKind;
          lines.push(`${path}: ${kind}`);
          if (dangling) {
            lines.push("  Note: the target could not be resolved; the metadata below is the link's own");
          }
          lines.push(`  Size: ${stats.size} bytes`);
          lines.push(`  Mode: ${stats.modeOctal}`);
          lines.push(`  Owner: uid=${stats.uid} gid=${stats.gid}`);
          lines.push(`  Modified: ${formatSftpTime(stats.mtime)}`);
          lines.push(`  Accessed: ${formatSftpTime(stats.atime)}`);
          return { content: [{ type: "text", text: lines.join("\n") }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_mkdir",
    `Create a directory on a remote host via SFTP. Set \`recursive: true\` to create parent directories as needed (like \`mkdir -p\`). Existing intermediate dirs are tolerated; an existing leaf path is still an error. Unlike the other SFTP tools, the path may be relative; like them, a leading ~ is refused.${SFTP_POOL_WAIT_NOTE}${POLICY_EXEMPT_NOTE}`,
    {
      ...connectionParams,
      path: SftpMkdirPathSchema.describe(
        "Path of the directory to create. Absolute (starting with /) is recommended and unambiguous. A relative path is also accepted and resolves against the SFTP working directory, which is normally the remote user's home (so a/b, not ~/a/b). A leading ~ is refused: SFTP has no shell to expand it.",
      ),
      recursive: z
        .boolean()
        .optional()
        .describe("Create parent directories as needed (default: false). Like `mkdir -p`."),
    },
    ADDITIVE_REMOTE,
    async ({ path, recursive, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          await makeDir(client, path, recursive ?? false);
          return { content: [{ type: "text", text: `Created directory ${path}` }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_delete",
    `Delete a file or empty directory on a remote host via SFTP. Auto-detects the path type and calls the right SFTP op (unlink for files/symlinks, rmdir for empty dirs). Recursive directory delete is intentionally NOT supported -- for that, run \`rm -rf\` explicitly as a remote shell command so the destructive intent is visible in the tool trace.${SFTP_POOL_WAIT_NOTE}${POLICY_EXEMPT_NOTE}`,
    {
      ...connectionParams,
      path: AbsoluteRemotePathSchema.describe(
        "Absolute path of the file or empty directory to delete. Must start with /.",
      ),
    },
    DESTRUCTIVE_REMOTE,
    async ({ path, ...conn }) => {
      return connectionPool.withConnection(
        conn,
        async (client) => {
          await deleteFile(client, path);
          return { content: [{ type: "text", text: `Deleted ${path}` }] };
        },
        poolWait(),
      );
    },
  );

  server.tool(
    "ssh_diagnose",
    "Diagnose SSH connectivity issues. Checks ssh-agent status, loaded keys, known_hosts, SSH config, and attempts a test connection. Use this BEFORE attempting SSH operations if you suspect connectivity issues, or AFTER a failed SSH operation to understand why it failed.",
    {
      host: HostSchema,
      port: ConfigPortSchema,
    },
    READ_ONLY_REMOTE,
    async ({ host, port }) => {
      const report = await diagnose(host, port);

      const lines: string[] = [];
      const t = report.target;
      const from = t?.fromConfig ? ` (from ssh_config: ${t.host}:${t.port})` : "";
      lines.push(`SSH Diagnostic Report for ${host}:${t?.port ?? port ?? 22}${from}`);
      lines.push(`Overall: ${report.overall.toUpperCase()}`);
      lines.push("");

      for (const check of report.checks) {
        const icon = check.status === "ok" ? "PASS" : check.status === "warning" ? "WARN" : "FAIL";
        lines.push(`[${icon}] ${check.name}`);
        lines.push(`  ${check.message}`);
        lines.push("");
      }

      if (report.suggestions.length > 0) {
        lines.push("Suggested fixes:");
        for (const s of report.suggestions) {
          lines.push(`  - ${s}`);
        }
      }

      return { content: [{ type: "text", text: lines.join("\n") }], isError: report.overall === "error" };
    },
  );

  // --- SSH Environment Management ---

  server.tool(
    "ssh_agent_ensure",
    "Ensure an ssh-agent is running and reachable. On Unix, if none answers, starts an ssh-agent scoped to this server (stopped when the server shuts down normally) and points this server's SSH_AUTH_SOCK at it. On Windows nothing is started: it reports how to start the OpenSSH agent service. Pass `host` (and the username / port you will connect with) when ~/.ssh/config may set an IdentityAgent for it, so the agent SSH connections to it actually offer is the one checked. Use this FIRST when SSH operations fail with agent-related errors.",
    agentParams,
    async (params) => {
      const resolved = agentToolArgs(params);
      if ("error" in resolved) return resolved.error;
      const result = await ensureAgent(...resolved.args);
      const lines: string[] = [];
      lines.push(result.message);
      if (result.socket) lines.push(`Socket: ${result.socket}`);
      if (result.keys.length > 0) {
        lines.push("Loaded keys:");
        for (const k of result.keys) lines.push(`  ${k}`);
      }
      if (result.env) {
        lines.push("Environment variables set in this session:");
        if (result.env.SSH_AUTH_SOCK) lines.push(`  SSH_AUTH_SOCK=${result.env.SSH_AUTH_SOCK}`);
        if (result.env.SSH_AGENT_PID) lines.push(`  SSH_AGENT_PID=${result.env.SSH_AGENT_PID}`);
      }
      return { content: [{ type: "text", text: lines.join("\n") }], isError: !result.reachable };
    },
  );

  server.tool(
    "ssh_key_list",
    'List all SSH private keys in ~/.ssh/ with their type, fingerprint, and whether they are loaded in the agent. Pass `host` (and the username / port you will connect with) when ~/.ssh/config may set an IdentityAgent for it, so "loaded" means loaded in the agent SSH connections to it offer. Use this to find which keys are available and which ones need to be loaded. Reports isError only when ~/.ssh exists but could not be read -- an absent or empty ~/.ssh is a successful answer with a ssh-keygen hint.',
    agentParams,
    READ_ONLY_LOCAL,
    async (params) => {
      const resolved = agentToolArgs(params);
      if ("error" in resolved) return resolved.error;
      // Three different situations all produce zero keys and only one of them is fixed by
      // running ssh-keygen, so each gets its own message and its own isError. Telling an
      // operator whose ~/.ssh is unreadable to "generate a key" sends them the wrong way.
      const listing = await listSshKeysDetailed(...resolved.args);

      if (listing.status === "unreadable") {
        // On Windows the cause is an NTFS ACL, which ls / chmod cannot show or change.
        const check =
          process.platform === "win32"
            ? `Check that it is a directory and that your account can read it: icacls "${listing.dir}"`
            : `Check that it is a directory and that you own it: ls -ld ${listing.dir}, then chmod 700 ${listing.dir}`;
        return {
          content: [
            {
              type: "text",
              text: `Could not read ${listing.dir}: ${listing.reason}. This is NOT "no keys" -- the directory exists but could not be listed. ${check}.`,
            },
          ],
          isError: true,
        };
      }

      if (listing.status === "no-dir") {
        return {
          content: [
            {
              type: "text",
              text: `No ~/.ssh directory yet (${listing.dir} does not exist). Generate a key to create it: ssh-keygen -t ed25519 -C "your@email.com"`,
            },
          ],
          isError: false,
        };
      }

      const keys = listing.keys;
      // ssh_config's IdentityAgent for `host` names an agent that did not answer (or none),
      // so the LOADED column below is not about the agent ssh_exec offers.
      const caveat = listing.caveat === undefined ? "" : `\n${listing.caveat}`;
      if (keys.length === 0) {
        return {
          content: [
            {
              type: "text",
              text: `No SSH private keys found in ~/.ssh/. Generate one: ssh-keygen -t ed25519 -C "your@email.com"${caveat}`,
            },
          ],
          isError: false,
        };
      }

      const lines: string[] = [`Found ${keys.length} SSH key(s):`, ""];
      for (const key of keys) {
        const status = key.loadedInAgent ? "LOADED" : "not loaded";
        lines.push(`${key.name} (${key.type}) [${status}]`);
        lines.push(`  Path: ${key.path}`);
        if (key.fingerprint) lines.push(`  Fingerprint: ${key.fingerprint}`);
        lines.push("");
      }
      if (listing.caveat !== undefined) lines.push(listing.caveat);
      return { content: [{ type: "text", text: lines.join("\n") }], isError: false };
    },
  );

  server.tool(
    "ssh_key_load",
    "Load an SSH private key into the running agent. Ensures the agent is running first. Pass `host` (and the username / port you will connect with) when ~/.ssh/config may set an IdentityAgent for it, so the key goes into the agent SSH connections to it offer. Use this after listing local keys shows one that is not loaded.",
    {
      keyPath: z.string().describe("Path to the SSH private key to load (e.g. ~/.ssh/id_ed25519)"),
      ...agentParams,
    },
    async ({ keyPath, ...params }) => {
      const resolved = agentToolArgs(params);
      if ("error" in resolved) return resolved.error;
      const result = await loadKey(keyPath, ...resolved.args);
      return { content: [{ type: "text", text: result.message }], isError: result.status === "error" };
    },
  );

  server.tool(
    "ssh_config_lookup",
    "Resolve the effective SSH configuration for a host. Shows hostname, user, port, identity files, proxy settings, and every value of the repeatable options (LocalForward, RemoteForward, DynamicForward, CertificateFile, SendEnv, SetEnv) from ~/.ssh/config. Use this to understand how SSH will connect to a host; pass the username and port the connection will use, since a `Match user` block and %r / %p in ~/.ssh/config resolve against them.",
    {
      host: HostSchema,
      username: UsernameSchema,
      port: PortSchema,
    },
    READ_ONLY_LOCAL,
    async ({ host, username, port }) => {
      // `ssh -G -l <user> -p <port>`, as ssh_exec's own resolution runs it, so a `Match
      // user` block and %r / %p resolve for the login and port that will actually be used.
      // Neither given: the bare `ssh -G <host>`.
      const target = {
        ...(username !== undefined ? { user: username } : {}),
        ...(port !== undefined ? { port } : {}),
      };
      const given = Object.keys(target).length > 0;
      const result = given ? await configLookup(host, target) : await configLookup(host);
      if ("error" in result) {
        return { content: [{ type: "text", text: result.error }], isError: true };
      }

      const as = [username !== undefined ? `as user ${username}` : "", port !== undefined ? `port ${port}` : ""]
        .filter(Boolean)
        .join(", ");
      const lines: string[] = [`SSH config for "${host}"${as ? ` (${as})` : ""}:`, ""];
      // Labels in ssh_config(5) spelling (canonicalSshKeyword), as the caller writes
      // them in ~/.ssh/config; `ssh -G` itself prints every keyword lowercase.
      lines.push(`  ${canonicalSshKeyword("hostname")}: ${result.hostname}`);
      lines.push(`  ${canonicalSshKeyword("user")}: ${result.user}`);
      lines.push(`  ${canonicalSshKeyword("port")}: ${result.port}`);
      // One path per line, in ssh's order (the order keys are tried): a path can
      // contain ", ", so a comma-joined line was ambiguous.
      if (result.identityFile.length > 0) {
        lines.push("  Identity files:");
        for (const f of result.identityFile) lines.push(`    ${f}`);
      }
      if (result.proxyJump) lines.push(`  ${canonicalSshKeyword("proxyjump")}: ${result.proxyJump}`);
      if (result.proxyCommand) lines.push(`  ${canonicalSshKeyword("proxycommand")}: ${result.proxyCommand}`);
      // Keywords `ssh -G` prints once per value: every value, one line each, as ssh
      // printed them, under the keyword's ssh_config(5) name (an unknown one as ssh
      // spelled it). A single-line list (UserKnownHostsFile, CanonicalDomains) is one
      // value and not shown here; neither are the single-valued defaults.
      const repeatable = Object.keys(result.multi).filter(
        (k) => k !== "identityfile" && (REPEATABLE_SSH_KEYWORDS.has(k) || result.multi[k].length > 1),
      );
      if (repeatable.length > 0) {
        lines.push("  Other repeatable options:");
        for (const k of repeatable) for (const v of result.multi[k]) lines.push(`    ${canonicalSshKeyword(k)} ${v}`);
      }
      return { content: [{ type: "text", text: lines.join("\n") }] };
    },
  );

  server.tool(
    "ssh_known_hosts_fix",
    "Remove a stale host key from known_hosts and re-scan the host to add the current key. Use this when you see 'Host key verification failed' errors, typically after a server has been recreated or reprovisioned.",
    {
      host: HostSchema,
      port: ConfigPortSchema,
    },
    async ({ host, port }) => {
      const result = await fixKnownHosts(host, port);
      const lines: string[] = [result.message];
      if (result.actions.length > 0) {
        lines.push("");
        lines.push("Actions taken:");
        for (const a of result.actions) lines.push(`  - ${a}`);
      }
      return { content: [{ type: "text", text: lines.join("\n") }], isError: result.status === "error" };
    },
  );

  server.tool(
    "ssh_test",
    "Quick connectivity test to an SSH host. Reports success/failure with timing and actionable error details. Lighter and faster than a full SSH environment diagnosis — use this for a quick check before running operations.",
    {
      host: HostSchema,
      port: ConfigPortSchema,
    },
    READ_ONLY_REMOTE,
    async ({ host, port }) => {
      const result = await testConnection(host, port);
      return { content: [{ type: "text", text: result.message }], isError: result.status === "error" };
    },
  );

  server.tool(
    "ssh_git_check",
    "Test Git-over-SSH authentication to a hosting provider (GitHub, GitLab, Bitbucket, etc). Verifies your SSH key is registered and working. Use this when git clone/pull/push fails with SSH errors.",
    {
      // .min(1), not a bare optional string: the handler defaults with `host || "github.com"`,
      // so an explicitly-empty host would silently probe github.com and report on a host the
      // caller never named -- and, because "" never reaches checkGitSsh, it would skip the
      // isValidHostname check checkGitSsh applies to the host it is given. Omitting the field
      // is the way to ask for the default; "" is rejected at the schema boundary.
      host: z
        .string()
        .min(1, "host must not be empty. Omit it to use the default (github.com).")
        .optional()
        .describe('Git hosting hostname (default: "github.com"). Omit for the default; an empty string is rejected.'),
      user: z
        .string()
        .min(1, "user must not be empty. Omit it to use the default (git).")
        .optional()
        .describe('SSH user for the git host (default: "git"). Omit for the default; an empty string is rejected.'),
    },
    READ_ONLY_REMOTE,
    async ({ host, user }) => {
      const result = await checkGitSsh(host || "github.com", user || "git");
      const lines: string[] = [result.message];
      if (result.authenticatedAs) {
        lines.push(`Authenticated as: ${result.authenticatedAs}`);
      }
      return { content: [{ type: "text", text: lines.join("\n") }], isError: result.status === "error" };
    },
  );

  // --- Higher-level operations ---

  server.tool(
    "ssh_multi_exec",
    "Execute a command on multiple remote hosts in parallel. Runs at most SSH_MCP_MAX_POOL_SIZE hosts at once (default 100) and works through a longer list as slots free up. `timeout` is per host: it bounds each host's command, not the whole call. Each parallel slot works through its share of the list one host at a time, so with the pool to itself a call can take up to about ceil(hosts / SSH_MCP_MAX_POOL_SIZE) x (`timeout` + connect time). The connection pool is shared with every other tool; when it is full this call waits for slots instead of failing, and gives up only when none of its own hosts holds a slot and a full `timeout` has passed with none of them starting or finishing. The hosts waiting at that point (up to one per parallel slot) and every host still queued then report `Connection pool is full`; the queued ones are never attempted. Rerun those hosts once the other calls finish, or raise SSH_MCP_MAX_POOL_SIZE. Returns a summary first (one status line per host: exit code, signal, or ERROR), then each host's output, so a proxy that cuts long results keeps every host's status. The whole result is flagged isError when ANY host failed to run the command or exited non-zero -- unlike the single-host exec tool, which reports a non-zero exit only in its status block and does not set isError. Use this instead of running the same command against each host one call at a time — it's faster and shows results side by side. Use `env` to set environment variables for this call without modifying the command string. Subject to SSH_MCP_COMMAND_WHITELIST / SSH_MCP_COMMAND_BLACKLIST if configured (policy is checked once, against the env-prefixed command, before fan-out). While a whitelist is active, shell control syntax and leading variable assignments are refused unless the server sets SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX=1. Policy is a best-effort guard rail, not a security boundary.",
    {
      // .min(1): `hosts: []` used to return an empty success block indistinguishable from a
      // no-op -- the same boundary rejection ssh_git_check applies to its empty host.
      hosts: z
        .array(z.string())
        .min(1, "hosts must not be empty. Name at least one host -- an empty list runs the command on nothing.")
        .describe("List of SSH hostnames or IPs"),
      command: z.string().describe("Shell command to execute on all hosts"),
      port: PortSchema,
      username: UsernameSchema,
      privateKeyPath: KeyPathSchema,
      password: PasswordSchema,
      env: EnvSchema,
      // Not the shared text: here the pool wait is the call-level no-progress budget, not a
      // wait before one command starts.
      timeout: TimeoutSchema.describe(
        "Per-host command timeout in milliseconds (default: 30000): bounds each host's command, not the whole call. Also the call's no-progress budget on a full pool (see the tool description).",
      ),
    },
    async ({ hosts, command, port, username, privateKeyPath, password, env, timeout }) => {
      // Same env-prefix + policy semantics as ssh_exec: one prefixed command string, checked
      // once here, then sent verbatim to every host. multiExec takes the final string.
      const { finalCommand, envPrefixApplied } = applyEnvPrefix(command, env);
      enforcePolicy(finalCommand, { envPrefixApplied });
      const hostConfigs = hosts.map((host) => ({ host, port, username, privateKeyPath, password }));
      const results = await multiExec(connectionPool, hostConfigs, finalCommand, timeout || DEFAULT_TIMEOUT_MS);

      // Summary FIRST, for the reason ssh_exec puts its status first: a proxy in front of this
      // server (Yaw MCP keeps about 100 KB) cuts whatever comes last, and with the status at
      // the end of each host's block one chatty early host cut the exit code -- and the whole
      // result -- of every host after it. One short line per host keeps every status inside
      // the cap. Only the first line of an error goes here: a connection failure carries a
      // multi-line diagnostics report, which stays in that host's block below.
      const failed = results.filter((r) => r.error || r.code !== 0).length;
      const lines: string[] = [`[summary: ${results.length} host(s), ${failed} failed]`];
      for (const r of results) {
        if (r.error) {
          lines.push(`${r.host}: ERROR ${r.error.split("\n", 1)[0]}`);
        } else {
          lines.push(`${r.host}: exit ${r.code}${r.signal ? `, signal ${r.signal}` : ""}`);
        }
      }
      lines.push("");
      for (const r of results) {
        lines.push(`--- ${r.host} ---`);
        if (r.error) {
          lines.push(`[ERROR] ${r.error}`);
        } else {
          if (r.stdout) lines.push(r.stdout);
          if (r.stderr) lines.push(`[stderr] ${r.stderr}`);
          // Same reason ssh_exec emits it above: a signal-killed command reports `code: -1`,
          // which on its own is indistinguishable from a generic channel failure.
          if (r.signal) lines.push(`[signal: ${r.signal}]`);
          lines.push(`[exit code: ${r.code}]`);
        }
        lines.push("");
      }
      return { content: [{ type: "text", text: lines.join("\n") }], isError: failed > 0 };
    },
  );

  server.tool(
    "ssh_find",
    "Search for files on a remote host. Wraps the find command with structured parameters so you don't have to construct find syntax manually.",
    {
      ...connectionParams,
      path: z
        .string()
        .describe(
          "Directory to search in (e.g. /var/log, ~/app). A leading ~ or ~/ is the remote user's home; ~otheruser is not expanded.",
        ),
      name: z.string().optional().describe("Filename pattern with wildcards (e.g. '*.log', 'config.*')"),
      type: z.enum(["f", "d", "l"]).optional().describe("File type: f=file, d=directory, l=symlink"),
      maxdepth: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe("Maximum directory depth to search (0 = the path itself only)"),
      minsize: z.string().optional().describe("Minimum file size (e.g. '1M', '100k')"),
      maxsize: z.string().optional().describe("Maximum file size (e.g. '10M', '500k')"),
      newer: z
        .string()
        .optional()
        .describe(
          "Reference file path -- find matches files modified more recently than this file. A leading ~ or ~/ is expanded as for path.",
        ),
      timeout: TimeoutSchema,
    },
    READ_ONLY_REMOTE,
    async ({ path, name, type, maxdepth, minsize, maxsize, newer, timeout, ...conn }) => {
      const timeoutMs = timeout || DEFAULT_TIMEOUT_MS;
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const files = await find(client, { path, name, type, maxdepth, minsize, maxsize, newer }, timeoutMs);
          if (files.length === 0) {
            return { content: [{ type: "text", text: "No files found." }] };
          }
          return { content: [{ type: "text", text: `Found ${files.length} result(s):\n${files.join("\n")}` }] };
        },
        poolWait(timeoutMs),
      );
    },
  );

  server.tool(
    "ssh_tail",
    "Read the last N lines of a file on a remote host, optionally filtering by a grep pattern. Use this for reading log files instead of running tail/grep by hand as a remote shell command.",
    {
      ...connectionParams,
      path: z
        .string()
        .describe(
          "Path to the file to tail: absolute (/var/log/syslog) or ~-relative (~/app/app.log, expanded to the remote user's home; ~otheruser is not expanded). A plain relative path resolves against the remote login directory.",
        ),
      lines: z
        .number()
        .int()
        .positive()
        .optional()
        .describe("Number of lines to read from the end (default: 100). Must be a positive integer."),
      grep: z.string().optional().describe("Case-insensitive pattern to filter lines"),
      timeout: TimeoutSchema,
    },
    READ_ONLY_REMOTE,
    async ({ path, lines, grep, timeout, ...conn }) => {
      const timeoutMs = timeout || DEFAULT_TIMEOUT_MS;
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const output = await tail(client, path, lines || 100, grep, timeoutMs);
          if (!output.trim()) {
            // Reachable only when stdout is blank AND stderr is empty. A missing or
            // unreadable file cannot land here: tail() (src/ops.ts) throws whenever stdout
            // is blank and stderr is not, which is exactly what tail writes for those cases
            // (stderr noise alongside real stdout is dropped, not thrown, but then stdout is
            // not blank). So the only thing this branch can be reporting is blank content.
            return {
              content: [
                {
                  type: "text",
                  text: grep
                    ? `No lines matching "${grep}" in last ${lines || 100} lines.`
                    : "File is empty (no content in the last lines read; whitespace-only counts as empty here).",
                },
              ],
            };
          }
          return { content: [{ type: "text", text: output }] };
        },
        poolWait(timeoutMs),
      );
    },
  );

  server.tool(
    "ssh_service_status",
    "Check the status of a systemd service on a remote host. Returns whether it's active, its PID, uptime, and description. Use this instead of running systemctl as a remote shell command.",
    {
      ...connectionParams,
      service: z.string().describe("Systemd service name (e.g. nginx, sshd, docker)"),
      timeout: TimeoutSchema,
    },
    READ_ONLY_REMOTE,
    async ({ service, timeout, ...conn }) => {
      const timeoutMs = timeout || DEFAULT_TIMEOUT_MS;
      return connectionPool.withConnection(
        conn,
        async (client) => {
          const status = await serviceStatus(client, service, timeoutMs);
          const lines: string[] = [];
          lines.push(`Service: ${status.name}`);
          lines.push(`Status: ${status.status}`);
          if (status.description) lines.push(`Description: ${status.description}`);
          if (status.pid) lines.push(`PID: ${status.pid}`);
          if (status.since) lines.push(`Since: ${status.since}`);
          lines.push("");
          lines.push(status.raw);
          // isError only when systemctl could not report on the unit at all (typo'd name,
          // missing unit file, systemd unreachable). "Service exists but is stopped" is a
          // legitimate state answer to "is this running?", not a failure -- callers gating
          // on running vs. stopped should read status.active.
          return { content: [{ type: "text", text: lines.join("\n") }], isError: status.unknown };
        },
        poolWait(timeoutMs),
      );
    },
  );
}
