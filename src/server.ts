import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ConnectionPool } from "./pool.js";
import { registerTools } from "./tools.js";
import { version } from "./version.js";

// The version lives in src/version.ts, the one module src/index.ts loads before
// answering --version; re-exported here so the library API is unchanged.
export { readPackageVersion, UNKNOWN_VERSION, version } from "./version.js";

/**
 * Routing guidance sent once, at initialize. Yaw MCP shows it when this server is
 * activated, capped at 2000 UTF-8 bytes, so it stays plain ASCII, well under that, and
 * about these tools only (src/tests/server.test.ts pins both). It must not carry
 * Yaw MCP's own framing markers, which the proxy strips or rejects.
 */
export const SERVER_INSTRUCTIONS = [
  "ssh-mcp runs commands and moves files on remote hosts over SSH, using ~/.ssh/config, the ssh-agent and known_hosts the way the OpenSSH client does.",
  "",
  "- After an auth, connect or host-key failure, run ssh_diagnose on that host before retrying. ssh_test is the quick check; ssh_key_list and ssh_key_load fix a key missing from the agent; ssh_known_hosts_fix replaces a stale host key.",
  "- Prefer the purpose-built tools over ssh_exec: ssh_read_file, ssh_ls, ssh_stat, ssh_find, ssh_tail, ssh_service_status. Use ssh_multi_exec for the same command on several hosts.",
  "- ssh_exec returns the exit code first, then stderr, then stdout. Proxies may cut long results (Yaw MCP keeps about 100 KB), so filter on the remote (grep, head, tail) instead of printing everything. Page a large file with ssh_read_file offset and length.",
  "- The SFTP tools take absolute remote paths (ssh_mkdir also accepts a relative one) and refuse ~. ssh_find and ssh_tail expand a leading ~ or ~/ to the remote home.",
  "- Host keys: a host already in known_hosts must match. An unknown host is trusted on every connection unless strict mode (SSH_MCP_STRICT_HOSTKEYS=1) is on; add it with ssh_known_hosts_fix first.",
  "- On Windows the agent is the OpenSSH Authentication Agent service pipe; if agent auth fails, ssh_agent_ensure checks that the agent is reachable.",
  "- SSH_MCP_COMMAND_WHITELIST / SSH_MCP_COMMAND_BLACKLIST gate only ssh_exec and ssh_multi_exec, not the SFTP write and delete tools, and are a best-effort guard rail rather than a security boundary. Under a whitelist, run one plain command: shell control syntax and leading variable assignments, including the env parameter, are refused by default.",
].join("\n");

export function createServer(pool?: ConnectionPool): McpServer {
  const server = new McpServer(
    {
      name: "ssh-mcp",
      version,
    },
    { instructions: SERVER_INSTRUCTIONS },
  );

  registerTools(server, pool);

  return server;
}

export type { DiagnosticReport, DiagnosticResult } from "./diagnose.js";
export {
  checkConnectivity,
  checkKnownHosts,
  checkSshAgent,
  checkSshConfig,
  checkSshKeys,
  diagnose,
} from "./diagnose.js";
export type { AgentResult, ConfigLookupResult, KeyInfo, SshKeyListing } from "./env.js";
export {
  checkGitSsh,
  configLookup,
  ensureAgent,
  fixKnownHosts,
  listSshKeys,
  listSshKeysDetailed,
  loadKey,
  testConnection,
} from "./env.js";
export type { FindOptions, MultiExecHost, MultiExecResult, ServiceStatus } from "./ops.js";
export { find, multiExec, serviceStatus, shellQuote, tail } from "./ops.js";
export type { PolicyContext } from "./policy.js";
export { enforcePolicy, isPolicyConfigured } from "./policy.js";
export type { AcquireOptions, PoolOptions } from "./pool.js";
export { ConnectionPool, isPoolFullError, POOL_FULL_ERROR_CODE, PoolFullError } from "./pool.js";
// HostKeyRejection / HostKeyRejectionReason are named by the public ResolvedConfig,
// so a consumer cannot fully type that value without them.
export type {
  DiagnosticsContext,
  ExecResult,
  FileRange,
  FileStats,
  HostKeyRejection,
  HostKeyRejectionReason,
  ResolvedConfig,
  SSHConfig,
  SshFailureKind,
} from "./ssh.js";
export {
  classifySshFailure,
  connect,
  connectRaw,
  connectWithProxy,
  deleteFile,
  downloadFile,
  exec,
  formatDiagnostics,
  INVALID_HOST_ERROR_CODE,
  InvalidHostError,
  isInvalidHostError,
  listDir,
  makeDir,
  readFile,
  readFileRange,
  readKnownHostsKeys,
  resolveConfig,
  statFile,
  uploadFile,
  writeFile,
} from "./ssh.js";
export { registerTools } from "./tools.js";
