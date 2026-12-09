import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// The agent tools' `host` (ssh_agent_ensure, ssh_key_load, ssh_key_list) must look up
// IdentityAgent exactly as the connection path does (resolveConfig ->
// resolveFromSshConfig -> resolveAgentSocket, ssh.ts), or the agent they check / load
// into is not the one ssh_exec offers:
//
//   - the same `ssh -G` argv: the caller's login and port (-l / -p), because an
//     IdentityAgent inside a `Match user` block, or one built from %r / %p, depends on
//     them. The lookup used to run a bare `ssh -G <host>`.
//   - the same hosts: ssh_exec runs `ssh -G` for a bare IPv6 literal (`::1`) and skips it
//     for an IDN (`bucher.de` with an umlaut). The lookup went through configLookup,
//     whose isValidHostname refuses a bare IPv6 literal, so the IdentityAgent of an IPv6
//     host was silently ignored.
//
// Only the subprocesses are faked; the real env.ts / diagnose.ts logic runs.
// ---------------------------------------------------------------------------

type Call = { cmd: string; args: string[]; sock: string | undefined };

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

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    existsSync: (p: unknown) => state.existing.has(String(p).replace(/\\/g, "/")) || actual.existsSync(p as string),
  };
});

import { ensureAgent, killStartedAgent, listSshKeysDetailed, loadKey } from "../env.js";

const OP_SOCK = "/home/jeff/.1password/agent.sock";
const AGENT_LIST = "256 SHA256:abcDEF123 jeff@box (ED25519)";
const NO_AGENT = "Could not open a connection to your authentication agent.";

/**
 * ssh -G names OP_SOCK as IdentityAgent only when `match(args)` holds (a `Match user
 * deploy` block, say); OP_SOCK answers `ssh-add -l`; nothing else does.
 */
function script(match: (args: string[]) => boolean, identityAgent = OP_SOCK) {
  state.handler = (c: Call) => {
    if (c.cmd === "ssh" && c.args.includes("-G")) {
      const lines = ["hostname x", "user jeff", "port 22"];
      if (match(c.args)) lines.push(`identityagent ${identityAgent}`);
      return { stdout: `${lines.join("\n")}\n` };
    }
    if (c.cmd === "ssh-add" && c.args[0] === "-l") {
      return c.sock === OP_SOCK ? { stdout: AGENT_LIST } : { fail: true, stderr: NO_AGENT };
    }
    if (c.cmd === "ssh-add") return { stdout: "Identity added" };
    if (c.cmd === "ssh-agent") {
      return {
        stdout:
          "SSH_AUTH_SOCK=/tmp/ssh-new/agent.1; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=999999; export SSH_AGENT_PID;\n",
      };
    }
    return { fail: true, stderr: `unexpected ${c.cmd}` };
  };
}

const gCalls = () => state.calls.filter((c) => c.cmd === "ssh" && c.args.includes("-G")).map((c) => c.args);
const hasLogin = (user: string) => (args: string[]) => {
  const i = args.indexOf("-l");
  return i !== -1 && args[i + 1] === user;
};

let platform: PropertyDescriptor | undefined;

beforeEach(() => {
  platform = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "linux" });
  vi.stubEnv("SSH_AUTH_SOCK", "");
  state.calls = [];
  state.handler = null;
  state.existing = new Set(["/home/jeff/.ssh/id_ed25519"]);
});

afterEach(() => {
  if (platform) Object.defineProperty(process, "platform", platform);
  vi.unstubAllEnvs();
  const kill = vi.spyOn(process, "kill").mockImplementation(() => true);
  killStartedAgent();
  kill.mockRestore();
});

describe("the IdentityAgent lookup carries the login and port ssh_exec resolves with", () => {
  it("ensureAgent: `ssh -G -l <user> -p <port> -- <host>`, so a Match-user IdentityAgent is found", async () => {
    script(hasLogin("deploy"));
    const result = await ensureAgent("web", { user: "deploy", port: 2222 });
    expect(gCalls()).toEqual([["-G", "-l", "deploy", "-p", "2222", "--", "web"]]);
    expect(result.socket).toBe(OP_SOCK);
    expect(result.started).toBe(false);
  });

  it("ssh_key_load loads into that agent", async () => {
    script(hasLogin("deploy"));
    const result = await loadKey("/home/jeff/.ssh/id_ed25519", "web", { user: "deploy" });
    expect(result.status).toBe("ok");
    expect(result.message).toBe("Key loaded: /home/jeff/.ssh/id_ed25519");
    const add = state.calls.find((c) => c.cmd === "ssh-add" && c.args[0] === "--");
    expect(add?.sock).toBe(OP_SOCK);
  });

  it("ssh_key_list asks that agent which keys are loaded", async () => {
    script(hasLogin("deploy"));
    await listSshKeysDetailed("web", { user: "deploy" });
    expect(gCalls()).toEqual([["-G", "-l", "deploy", "--", "web"]]);
    const probe = state.calls.find((c) => c.cmd === "ssh-add" && c.args[0] === "-l");
    expect(probe?.sock).toBe(OP_SOCK);
  });

  it("without a login or port the lookup is the bare `ssh -G -- <host>`, as before", async () => {
    script(() => true);
    await ensureAgent("web");
    expect(gCalls()).toEqual([["-G", "--", "web"]]);
  });

  it("a login ssh would refuse is left out of -l, exactly as sshGArgs leaves it out for ssh_exec", async () => {
    script(() => true);
    await ensureAgent("web", { user: "DOMAIN\\svc" });
    expect(gCalls()).toEqual([["-G", "--", "web"]]);
  });
});

describe("the IdentityAgent lookup covers the hosts ssh_exec resolves through ssh -G", () => {
  it("a bare IPv6 literal is looked up (ssh_exec runs `ssh -G -- ::1` for it)", async () => {
    script(() => true);
    const result = await ensureAgent("::1");
    expect(gCalls()).toEqual([["-G", "--", "::1"]]);
    expect(result.socket).toBe(OP_SOCK);
  });

  it("an IDN never reaches ssh -G, as on the connection path: the plain SSH_AUTH_SOCK order", async () => {
    script(() => true);
    vi.stubEnv("SSH_AUTH_SOCK", OP_SOCK);
    const result = await ensureAgent("bücher.de");
    expect(gCalls()).toEqual([]);
    expect(result.socket).toBe(OP_SOCK);
    expect(result.message).not.toContain("IdentityAgent");
  });
});

describe("a socket the IdentityAgent step probed is not probed again", () => {
  it("IdentityAgent $SSH_AUTH_SOCK naming a dead socket: one `ssh-add -l` against it, not two", async () => {
    script(() => true, "$SSH_AUTH_SOCK");
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const result = await ensureAgent("web");
    const probes = state.calls.filter((c) => c.cmd === "ssh-add" && c.args[0] === "-l" && c.sock === "/tmp/dead.sock");
    expect(probes).toHaveLength(1);
    // Nothing answered, so a private agent was started -- and the note says connections
    // still offer the IdentityAgent socket, not it.
    expect(result.started).toBe(true);
    expect(result.message).toContain('IdentityAgent "$SSH_AUTH_SOCK" is set in ssh_config for web');
  });
});
