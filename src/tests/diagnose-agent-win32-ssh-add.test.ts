import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// checkSshAgent's Windows pipe probe vs an MSYS ssh-add on PATH.
//
// The pipe is reached by running ssh-add with SSH_AUTH_SOCK unset, and only the
// Win32-OpenSSH build then falls back to \\.\pipe\openssh-ssh-agent. An MSYS /
// Git-for-Windows ssh-add -- the bare `ssh-add` when the MCP host was launched from
// Git Bash -- says "Could not open a connection to your authentication agent", so
// ssh_diagnose reported the running service as "not running" (and told the user to
// start it) while ssh_exec, whose ssh2 dials the pipe itself, worked. Same blind spot
// env.ts's probeAgent closed with its System32 retry.
//
// SystemRoot points at a temp dir, so whether "System32's ssh-add" exists is up to
// each test, not the machine.
// ---------------------------------------------------------------------------

type Call = { cmd: string; args: string[]; sock: string | undefined };
type FakeRun = { stdout?: string; stderr?: string; fail?: boolean };
let calls: Call[] = [];
let handler: (cmd: string, args: string[]) => FakeRun = () => ({ fail: true });

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: { env?: NodeJS.ProcessEnv }) => {
      calls.push({ cmd, args, sock: opts?.env?.SSH_AUTH_SOCK });
      const r = handler(cmd, args);
      if (r.fail) {
        throw Object.assign(new Error("Command failed"), {
          status: 2,
          stdout: Buffer.from(r.stdout ?? ""),
          stderr: Buffer.from(r.stderr ?? ""),
        });
      }
      return r.stdout ?? "";
    },
  });
});

const { checkSshAgent, win32SystemSshAdd } = await import("../diagnose.js");

const MSYS_REFUSAL = "Could not open a connection to your authentication agent.";
const KEYS = "256 SHA256:abc me@host (ED25519)";
const realPlatform = Object.getOwnPropertyDescriptor(process, "platform");
const setPlatform = (value: NodeJS.Platform) =>
  Object.defineProperty(process, "platform", { value, configurable: true });

let root = "";
let system32SshAdd = "";
const installSystem32SshAdd = () => {
  mkdirSync(join(root, "System32", "OpenSSH"), { recursive: true });
  writeFileSync(system32SshAdd, "");
};
const isSystem32 = (cmd: string) =>
  cmd.replace(/\\/g, "/").toLowerCase() === system32SshAdd.replace(/\\/g, "/").toLowerCase();

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ssh-mcp-sysroot-"));
  system32SshAdd = join(root, "System32", "OpenSSH", "ssh-add.exe");
  vi.stubEnv("SystemRoot", root);
  vi.stubEnv("SSH_AUTH_SOCK", "");
  setPlatform("win32");
  calls = [];
  // PATH's ssh-add is MSYS: it never finds the pipe. System32's answers with a key.
  handler = (cmd) => (isSystem32(cmd) ? { stdout: KEYS } : { fail: true, stderr: MSYS_REFUSAL });
});
afterEach(() => {
  vi.unstubAllEnvs();
  if (realPlatform) Object.defineProperty(process, "platform", realPlatform);
  rmSync(root, { recursive: true, force: true });
});

describe("checkSshAgent on win32 with an MSYS ssh-add first on PATH", () => {
  it("finds the running service through System32's ssh-add, with SSH_AUTH_SOCK unset", async () => {
    installSystem32SshAdd();
    const result = await checkSshAgent();
    expect(result.status).toBe("ok");
    expect(result.message).toContain(KEYS);
    expect(calls.map((c) => [isSystem32(c.cmd) ? "system32" : c.cmd, c.sock])).toEqual([
      ["ssh-add", undefined],
      ["system32", undefined],
    ]);
  });

  it("System32's 'no identities' is a running agent with no keys, not 'not running'", async () => {
    installSystem32SshAdd();
    handler = (cmd) =>
      isSystem32(cmd) ? { fail: true, stdout: "The agent has no identities." } : { fail: true, stderr: MSYS_REFUSAL };
    const result = await checkSshAgent();
    expect(result.status).toBe("warning");
    expect(result.message).toContain("no keys loaded");
  });

  it("with no System32 copy the answer stands, and nothing else is spawned", async () => {
    const result = await checkSshAgent();
    expect(result.status).toBe("error");
    expect(result.message).toContain("not running");
    expect(calls).toHaveLength(1);
  });

  it("a PATH ssh-add that reaches the pipe is never second-guessed", async () => {
    installSystem32SshAdd();
    handler = () => ({ stdout: KEYS });
    expect((await checkSshAgent()).status).toBe("ok");
    expect(calls).toHaveLength(1);
  });

  it("a PATH ssh-add reporting 'no identities' already reached the agent: no retry", async () => {
    installSystem32SshAdd();
    handler = (cmd) => (isSystem32(cmd) ? { stdout: KEYS } : { fail: true, stdout: "The agent has no identities." });
    expect((await checkSshAgent()).status).toBe("warning");
    expect(calls).toHaveLength(1);
  });

  it("SSH_AUTH_SOCK set to the default pipe (ssh2/MSYS spelling) is that pipe, not a stale socket", async () => {
    installSystem32SshAdd();
    vi.stubEnv("SSH_AUTH_SOCK", "//./pipe/openssh-ssh-agent");
    const result = await checkSshAgent();
    expect(result.status).toBe("ok");
    expect(result.message).not.toContain("SSH_AUTH_SOCK");
  });

  it("a stale SSH_AUTH_SOCK beside the service found via System32 is still the stale-socket warning", async () => {
    installSystem32SshAdd();
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-XXXX/agent.1");
    const result = await checkSshAgent();
    expect(result.status).toBe("warning");
    expect(result.message).toContain('SSH_AUTH_SOCK is set to "/tmp/ssh-XXXX/agent.1"');
  });
});

describe("checkSshAgent elsewhere", () => {
  it("linux never consults a System32 ssh-add", async () => {
    installSystem32SshAdd();
    setPlatform("linux");
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const result = await checkSshAgent();
    expect(result.status).toBe("error");
    expect(calls).toHaveLength(1);
  });

  it("win32SystemSshAdd (shared with callers off the pipe path) is win32-only", () => {
    installSystem32SshAdd();
    expect(win32SystemSshAdd()).toBe(system32SshAdd);
    setPlatform("linux");
    expect(win32SystemSshAdd()).toBeUndefined();
  });
});
