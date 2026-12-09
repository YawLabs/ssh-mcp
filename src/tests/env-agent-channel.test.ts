import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// Which agent the agent tools (ssh_agent_ensure, ssh_key_load, ssh_key_list) talk to,
// and what they tell the operator when that is not the agent connections use.
//
//   - ssh_config IdentityAgent: since 1.0.0 the connection path offers IdentityAgent
//     before $SSH_AUTH_SOCK (resolveAgentSocket, ssh.ts). The agent tools looked only at
//     SSH_AUTH_SOCK and the Windows pipe, so with `IdentityAgent ~/.1password/agent.sock`
//     ssh_key_load loaded a key into an agent ssh_exec never offers, and said "Key loaded".
//   - Windows, ssh-mcp launched from Git Bash: the bare `ssh-add` is the MSYS build, which
//     never tries the OpenSSH named pipe, so the pipe probe always failed and the tools
//     reported "agent not running" while ssh_exec (ssh2 dials the pipe itself) worked.
//   - A too-open key on Windows is an ACL problem; `chmod 600` cannot fix it.
//   - The started agent's message promised it "will terminate when the server exits",
//     which a force-killed server does not honour.
//
// Only the subprocesses are faked (node:child_process); the real env.ts / diagnose.ts
// logic runs. Every call records the SSH_AUTH_SOCK its child would see.
// ---------------------------------------------------------------------------

type Call = { cmd: string; args: string[]; sock: string | undefined };
type FakeRun = { stdout?: string; stderr?: string; fail?: boolean };

const state = vi.hoisted(() => ({
  calls: [] as Array<{ cmd: string; args: string[]; sock: string | undefined }>,
  handler: null as
    | ((c: { cmd: string; args: string[]; sock: string | undefined }) => {
        stdout?: string;
        stderr?: string;
        fail?: boolean;
      })
    | null,
  existing: new Set<string>(),
}));

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: { env?: Record<string, string | undefined> }) => {
      const env = opts?.env ?? process.env;
      const call = { cmd, args, sock: env.SSH_AUTH_SOCK };
      state.calls.push(call);
      if (!state.handler) throw new Error(`unexpected subprocess ${cmd} ${args.join(" ")}`);
      const r = state.handler(call);
      if (r.fail) {
        throw Object.assign(new Error("Command failed"), {
          stdout: Buffer.from(r.stdout ?? ""),
          stderr: Buffer.from(r.stderr ?? ""),
          status: 2,
        });
      }
      return r.stdout ?? "";
    },
  });
});

// Key files the tests name exist; everything else goes to the real filesystem.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    existsSync: (p: unknown) => state.existing.has(String(p).replace(/\\/g, "/")) || actual.existsSync(p as string),
  };
});

import { ensureAgent, killStartedAgent, listSshKeysDetailed, loadKey } from "../env.js";

const AGENT_LIST = "256 SHA256:abcDEF123 jeff@box (ED25519)";
const NO_AGENT = "Could not open a connection to your authentication agent.";

const sshG = (identityAgent?: string) =>
  ["hostname x", "user jeff", "port 22", ...(identityAgent ? [`identityagent ${identityAgent}`] : []), ""].join("\n");

/** Scripts ssh -G and ssh-add; `agents` maps a socket (undefined = no SSH_AUTH_SOCK) to its `ssh-add -l` answer. */
function script(opts: {
  identityAgent?: string;
  agents: Record<string, string>;
  pathSshAddReachesPipe?: boolean;
  onAdd?: (c: Call) => FakeRun;
}) {
  state.handler = (c) => {
    if (c.cmd === "ssh" && c.args.includes("-G")) return { stdout: sshG(opts.identityAgent) };
    const isSshAdd = c.cmd === "ssh-add" || /ssh-add\.exe$/i.test(c.cmd);
    if (isSshAdd && c.args[0] === "-l") {
      // The default Windows pipe is reached with SSH_AUTH_SOCK unset -- but only by the
      // Win32-OpenSSH binary, never by an MSYS one on PATH.
      if (c.sock === undefined) {
        const win32Binary = /ssh-add\.exe$/i.test(c.cmd) || opts.pathSshAddReachesPipe === true;
        const pipe = opts.agents.PIPE;
        return win32Binary && pipe !== undefined ? { stdout: pipe } : { fail: true, stderr: NO_AGENT };
      }
      const answer = opts.agents[c.sock];
      return answer !== undefined ? { stdout: answer } : { fail: true, stderr: NO_AGENT };
    }
    if (isSshAdd) return opts.onAdd ? opts.onAdd(c) : { stdout: "Identity added" };
    if (c.cmd === "ssh-agent")
      return {
        stdout:
          "SSH_AUTH_SOCK=/tmp/ssh-new/agent.1; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=999999; export SSH_AGENT_PID;\n",
      };
    return { fail: true, stderr: `unexpected ${c.cmd}` };
  };
}

let platform: PropertyDescriptor | undefined;
const setPlatform = (p: NodeJS.Platform) => Object.defineProperty(process, "platform", { value: p });

beforeEach(() => {
  platform = Object.getOwnPropertyDescriptor(process, "platform");
  setPlatform("linux");
  vi.stubEnv("SSH_AUTH_SOCK", "");
  state.calls = [];
  state.handler = null;
  state.existing = new Set(["/home/jeff/.ssh/id_ed25519"]);
});

afterEach(() => {
  if (platform) Object.defineProperty(process, "platform", platform);
  vi.unstubAllEnvs();
  // A test that reached startAgent recorded a fake PID; forget it without signalling.
  const kill = vi.spyOn(process, "kill").mockImplementation(() => true);
  killStartedAgent();
  kill.mockRestore();
});

describe("ssh_config IdentityAgent decides which agent the agent tools use", () => {
  it("probes and reports the IdentityAgent socket when it answers", async () => {
    script({
      identityAgent: "/home/jeff/.1password/agent.sock",
      agents: { "/home/jeff/.1password/agent.sock": AGENT_LIST },
    });

    const result = await ensureAgent("web");

    expect(result.reachable).toBe(true);
    expect(result.socket).toBe("/home/jeff/.1password/agent.sock");
    expect(result.keys).toEqual([AGENT_LIST]);
    // Nothing was started: the configured agent answered.
    expect(state.calls.some((c) => c.cmd === "ssh-agent")).toBe(false);
  });

  it("ssh_key_load loads into the IdentityAgent socket, not $SSH_AUTH_SOCK", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({
      identityAgent: "/home/jeff/.1password/agent.sock",
      agents: { "/home/jeff/.1password/agent.sock": AGENT_LIST, "/tmp/ssh-other/agent.7": AGENT_LIST },
    });

    const result = await loadKey("/home/jeff/.ssh/id_ed25519", "web");

    expect(result.status).toBe("ok");
    const add = state.calls.find((c) => c.cmd === "ssh-add" && c.args[0] === "--");
    expect(add?.sock).toBe("/home/jeff/.1password/agent.sock");
  });

  it("says so when the IdentityAgent socket is dead and another agent answered", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "/home/jeff/.1password/agent.sock", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const result = await ensureAgent("web");

    expect(result.reachable).toBe(true);
    expect(result.socket).toBe("/tmp/ssh-other/agent.7");
    expect(result.message).toContain('IdentityAgent "/home/jeff/.1password/agent.sock"');
    expect(result.message).toContain("ssh_exec will not see this agent's keys");
  });

  it("carries the same caveat on a successful ssh_key_load", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "/home/jeff/.1password/agent.sock", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const result = await loadKey("/home/jeff/.ssh/id_ed25519", "web");

    expect(result.status).toBe("ok");
    expect(result.message).toContain("Key loaded: /home/jeff/.ssh/id_ed25519");
    expect(result.message).toContain('IdentityAgent "/home/jeff/.1password/agent.sock"');
  });

  it("names IdentityAgent none: connections offer no agent at all", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "none", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const result = await ensureAgent("web");

    expect(result.reachable).toBe(true);
    // Exact: `none` has its own wording, not the unset-`$VAR` one (which would read
    // "...and one is not set in this server's environment").
    expect(result.message).toBe(
      "ssh-agent running with 1 key(s) loaded Note: IdentityAgent none is set in ssh_config for web, so connections offer no agent at all and ssh_exec will not see this agent's keys. Remove that line, or pass privateKeyPath.",
    );
  });

  it("names an IdentityAgent $VAR whose variable is unset: connections offer no agent", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    vi.stubEnv("OP_AGENT_SOCK", "");
    script({ identityAgent: "$OP_AGENT_SOCK", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const result = await ensureAgent("web");

    expect(result.socket).toBe("/tmp/ssh-other/agent.7");
    expect(result.message).toBe(
      "ssh-agent running with 1 key(s) loaded Note: IdentityAgent $OP_AGENT_SOCK is set in ssh_config for web, and OP_AGENT_SOCK is not set in this server's environment, so connections offer no agent and ssh_exec will not see this agent's keys.",
    );
  });

  it("an IdentityAgent $VAR that is set is that socket (resolveAgentSocket reads the variable)", async () => {
    vi.stubEnv("OP_AGENT_SOCK", "/home/jeff/.1password/agent.sock");
    script({ identityAgent: "$OP_AGENT_SOCK", agents: { "/home/jeff/.1password/agent.sock": AGENT_LIST } });

    const result = await ensureAgent("web");

    expect(result.socket).toBe("/home/jeff/.1password/agent.sock");
    expect(result.message).toBe("ssh-agent (ssh_config IdentityAgent) running with 1 key(s) loaded");
  });

  it("the caveat rides on a freshly started agent too (Unix)", async () => {
    script({ identityAgent: "/home/jeff/.1password/agent.sock", agents: {} });

    const result = await ensureAgent("web");

    expect(result.started).toBe(true);
    expect(result.message).toContain('IdentityAgent "/home/jeff/.1password/agent.sock"');
  });

  it("IdentityAgent SSH_AUTH_SOCK (or unset) keeps the plain behaviour: no caveat", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "SSH_AUTH_SOCK", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });
    expect((await ensureAgent("web")).message).toBe("ssh-agent running with 1 key(s) loaded");

    script({ agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });
    expect((await ensureAgent("web")).message).toBe("ssh-agent running with 1 key(s) loaded");
  });

  it("without a host there is no ssh -G at all: the plain SSH_AUTH_SOCK order, no extra spawn", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "/home/jeff/.1password/agent.sock", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const result = await ensureAgent();

    expect(result.socket).toBe("/tmp/ssh-other/agent.7");
    expect(state.calls.map((c) => c.cmd)).toEqual(["ssh-add"]);
  });

  it("asks ssh -G about the host it was given", async () => {
    script({
      identityAgent: "/home/jeff/.1password/agent.sock",
      agents: { "/home/jeff/.1password/agent.sock": AGENT_LIST },
    });

    await ensureAgent("web");

    const g = state.calls.find((c) => c.cmd === "ssh");
    expect(g?.args).toContain("-G");
    expect(g?.args.at(-1)).toBe("web");
  });

  it("the ssh_key_list LOADED column comes from the IdentityAgent agent, with the caveat when it is dead", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ identityAgent: "/home/jeff/.1password/agent.sock", agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });

    const listing = await listSshKeysDetailed("web");

    // Whatever ~/.ssh holds, the listing says the loaded column is not the connection's agent.
    if (listing.status === "ok") expect(listing.caveat).toContain('IdentityAgent "/home/jeff/.1password/agent.sock"');
  });

  it("a failing ssh -G (no ssh client) falls back to the old order, silently", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/ssh-other/agent.7");
    script({ agents: { "/tmp/ssh-other/agent.7": AGENT_LIST } });
    const inner = state.handler;
    state.handler = (c) =>
      c.cmd === "ssh" ? { fail: true, stderr: "spawn ssh ENOENT" } : (inner as NonNullable<typeof inner>)(c);

    const result = await ensureAgent("web");

    expect(result.socket).toBe("/tmp/ssh-other/agent.7");
    expect(result.message).toBe("ssh-agent running with 1 key(s) loaded");
  });
});

describe("Windows: the pipe is probed with the Win32-OpenSSH ssh-add, not an MSYS one on PATH", () => {
  const SYSTEM32_SSH_ADD = join("C:\\Windows", "System32", "OpenSSH", "ssh-add.exe").replace(/\\/g, "/");

  beforeEach(() => {
    setPlatform("win32");
    vi.stubEnv("SystemRoot", "C:\\Windows");
    state.existing.add(SYSTEM32_SSH_ADD);
  });

  it("finds the running service through System32's ssh-add when PATH's ssh-add is MSYS", async () => {
    script({ agents: { PIPE: AGENT_LIST }, pathSshAddReachesPipe: false });

    const result = await ensureAgent();

    expect(result.reachable).toBe(true);
    expect(result.message).toBe("Windows OpenSSH agent running with 1 key(s) loaded");
  });

  it("ssh_key_load loads through that same binary", async () => {
    script({ agents: { PIPE: AGENT_LIST }, pathSshAddReachesPipe: false });
    state.existing.add("C:/Users/jeff/.ssh/id_ed25519");

    const result = await loadKey("C:/Users/jeff/.ssh/id_ed25519");

    expect(result.status).toBe("ok");
    const add = state.calls.find((c) => c.args[0] === "--");
    expect(add?.cmd.replace(/\\/g, "/")).toBe(SYSTEM32_SSH_ADD);
  });

  it("a too-open key gets the icacls remedy, not chmod", async () => {
    script({
      agents: { PIPE: AGENT_LIST },
      onAdd: () => ({
        fail: true,
        stderr: "Permissions for 'C:\\Users\\jeff\\.ssh\\id_ed25519' are too open.\nThis private key will be ignored.",
      }),
    });
    state.existing.add("C:/Users/jeff/.ssh/id_ed25519");

    const result = await loadKey("C:/Users/jeff/.ssh/id_ed25519");

    expect(result.status).toBe("error");
    expect(result.message).toContain("icacls");
    expect(result.message).toContain("/inheritance:r");
    expect(result.message).not.toContain("chmod");
  });
});

describe("the started agent's message does not over-promise", () => {
  it("says the agent is stopped on normal shutdown, not that it always terminates", async () => {
    script({ agents: {} });

    const result = await ensureAgent();

    expect(result.started).toBe(true);
    expect(result.message).not.toContain("will terminate when the server exits");
    expect(result.message).toContain("stopped when the server shuts down normally");
  });
});

describe("Windows: the forward-slash pipe spelling is the default pipe too", () => {
  // ssh2 and MSYS write the OpenSSH pipe as //./pipe/openssh-ssh-agent. Compared verbatim
  // against \\.\pipe\openssh-ssh-agent it missed: the System32 ssh-add retry never ran,
  // and that spelling went to ssh-add as SSH_AUTH_SOCK instead of being unset.
  const SYSTEM32_SSH_ADD = join("C:\\Windows", "System32", "OpenSSH", "ssh-add.exe").replace(/\\/g, "/");
  const SLASH_PIPE = "//./pipe/openssh-ssh-agent";

  beforeEach(() => {
    setPlatform("win32");
    vi.stubEnv("SystemRoot", "C:\\Windows");
    state.existing.add(SYSTEM32_SSH_ADD);
  });

  it("SSH_AUTH_SOCK=//./pipe/openssh-ssh-agent reaches the service through System32's ssh-add", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", SLASH_PIPE);
    script({ agents: { PIPE: AGENT_LIST }, pathSshAddReachesPipe: false });

    const result = await ensureAgent();

    expect(result.reachable).toBe(true);
    // Every ssh-add probe ran with SSH_AUTH_SOCK unset, never with the slash spelling.
    expect(state.calls.filter((c) => c.args[0] === "-l").every((c) => c.sock === undefined)).toBe(true);
    // And the pipe was not probed a second time after the SSH_AUTH_SOCK attempt.
    expect(state.calls.filter((c) => c.args[0] === "-l").length).toBe(2);
  });

  it("IdentityAgent //./pipe/openssh-ssh-agent reaches the service the same way", async () => {
    script({ identityAgent: SLASH_PIPE, agents: { PIPE: AGENT_LIST }, pathSshAddReachesPipe: false });

    const result = await ensureAgent("web");

    expect(result.reachable).toBe(true);
    // Reached as the IdentityAgent agent itself, so no "ssh_exec will not see" caveat.
    expect(result.message).toBe("ssh-agent (ssh_config IdentityAgent) running with 1 key(s) loaded");
    expect(state.calls.filter((c) => c.args[0] === "-l").every((c) => c.sock === undefined)).toBe(true);
  });
});
