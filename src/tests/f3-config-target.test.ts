import { beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// The diagnostic/env tools must honour ~/.ssh/config Port and HostName the way
// ssh_exec does. Two halves:
//   - the `ssh` probe reads ssh_config itself, so it must NOT be handed `-p 22`
//     when the caller gave no port (a command-line -p beats the config's Port);
//   - ssh-keyscan and the `ssh-keygen -F/-R` known_hosts lookups do NOT read
//     ssh_config, so they must be given the `ssh -G`-resolved hostname and port.
// Only the subprocess is faked (node:child_process), so the real runArgs, the
// real configLookup parse and the real callers all run.
// ---------------------------------------------------------------------------

type FakeRun = { stdout?: string; stderr?: string; fail?: boolean };

let execHandler: (cmd: string, args: string[]) => FakeRun = () => ({ fail: true, stderr: "unscripted" });
let calls: { cmd: string; args: string[] }[] = [];

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      calls.push({ cmd, args });
      const r = execHandler(cmd, args);
      if (r.fail) {
        const err = new Error("Command failed") as Error & { stdout?: Buffer; stderr?: Buffer };
        err.stdout = Buffer.from(r.stdout ?? "");
        err.stderr = Buffer.from(r.stderr ?? "");
        throw err;
      }
      return r.stdout ?? "";
    },
  });
});

// known_hosts "exists" (so checkKnownHosts runs its lookups); everything else under
// ~/.ssh is absent, so the report never reads the developer's real config or keys.
// appendFileSync is always stubbed: fixKnownHosts must never touch the real file.
const appends: string[] = [];
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const underSsh = (p: unknown) => /[\\/]\.ssh([\\/]|$)/.test(String(p));
  return {
    ...actual,
    existsSync: (p: unknown) => (underSsh(p) ? /known_hosts$/.test(String(p)) : actual.existsSync(p as string)),
    appendFileSync: (_p: unknown, data: unknown) => {
      appends.push(String(data));
    },
  };
});

import { diagnose } from "../diagnose.js";
import { fixKnownHosts, testConnection } from "../env.js";
import { registerTools } from "../tools.js";

const SSH_G_WEB = "host web\nhostname 10.0.0.5\nport 2222\nuser deploy\nidentityfile ~/.ssh/id_ed25519\n";

/** A machine where `ssh -G web` resolves to 10.0.0.5:2222 and every probe succeeds. */
function machine(sshG: (host: string) => FakeRun = (h) => (h === "web" ? { stdout: SSH_G_WEB } : { fail: true })) {
  execHandler = (cmd, args) => {
    // The host is the LAST argv entry: `-G [-l user] [-p port] -- host`.
    if (cmd === "ssh" && args[0] === "-G") return sshG(args.at(-1) as string);
    if (cmd === "ssh") return { stdout: "SSH_OK" };
    if (cmd === "ssh-keygen" && args[0] === "-F") return { stdout: "" };
    if (cmd === "ssh-keygen" && args[0] === "-R") return { stdout: "" };
    if (cmd === "ssh-keyscan") return { stdout: "[10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" };
    return { fail: true, stderr: `unscripted ${cmd}` };
  };
}

const probeCall = () => calls.find((c) => c.cmd === "ssh" && c.args[0] !== "-G");

beforeEach(() => {
  calls = [];
  appends.length = 0;
});

describe("F3 -- ssh-keyscan and known_hosts lookups target the ssh_config-resolved host:port", () => {
  it("ssh_known_hosts_fix scans [10.0.0.5]:2222 for alias `web`, not web:22", async () => {
    machine();
    const result = await fixKnownHosts("web");
    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "-p", "2222", "10.0.0.5"]);
    expect(calls.find((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R")?.args).toEqual(["-R", "[10.0.0.5]:2222"]);
    expect(result.status).toBe("ok");
    expect(appends).toHaveLength(1);
  });

  it("an explicit port still beats the config's Port, but the HostName is still resolved", async () => {
    machine();
    await fixKnownHosts("web", 2200);
    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "-p", "2200", "10.0.0.5"]);
  });

  it("falls back to the host as given and port 22 when `ssh -G` is unavailable", async () => {
    machine(() => ({ fail: true, stderr: "ssh: not found" }));
    await fixKnownHosts("web");
    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "web"]);
  });

  it("keeps the alias when the resolved HostName fails isValidHostname (it never reaches an argv)", async () => {
    machine(() => ({ stdout: "hostname -oProxyCommand=evil\nport 2222\n" }));
    await fixKnownHosts("web");
    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "-p", "2222", "web"]);
  });

  it("diagnose() looks up and suggests [10.0.0.5]:2222, and its probe carries no -p", async () => {
    machine();
    const report = await diagnose("web");
    expect(calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-F").map((c) => c.args[1])).toContain(
      "[10.0.0.5]:2222",
    );
    // Platform-neutral: win32 leads with ssh_known_hosts_fix and pipes to Out-File (keyscanCommand).
    const addKey = report.suggestions.find((s) => s.startsWith("Add host key: "));
    expect(addKey).toContain('ssh-keyscan -H -p 2222 "10.0.0.5"');
    expect(probeCall()?.args).not.toContain("-p");
    expect(report.target).toMatchObject({ host: "10.0.0.5", port: 2222, fromConfig: true });
    expect(report.target?.hostKeyAlias).toBeUndefined();
  });
});

describe("F3 -- the ssh probe lets ssh_config's Port apply when no port was given", () => {
  it("ssh_test passes no -p for alias `web` and reports the effective port", async () => {
    machine();
    const result = await testConnection("web");
    expect(probeCall()?.args).not.toContain("-p");
    expect(probeCall()?.args.slice(-3)).toEqual(["web", "echo", "SSH_OK"]);
    expect(result.message).toMatch(/^Connected to web:2222 /);
  });

  it("ssh_test passes -p when the caller gave a port explicitly", async () => {
    machine();
    await testConnection("web", 2200);
    const args = probeCall()?.args ?? [];
    expect(args[args.indexOf("-p") + 1]).toBe("2200");
  });
});

describe("F3 -- the ssh_diagnose report header shows the effective port", () => {
  type Handler = (a: Record<string, unknown>) => Promise<{ content: { text: string }[] }>;
  function tool(name: string): Handler {
    const tools = new Map<string, Handler>();
    const server = { tool: (...args: unknown[]) => tools.set(args[0] as string, args.at(-1) as Handler) };
    registerTools(server as never);
    const t = tools.get(name);
    if (!t) throw new Error(`${name} not registered`);
    return t;
  }

  it("says the port came from ssh_config", async () => {
    machine();
    const text = (await tool("ssh_diagnose")({ host: "web" })).content[0].text;
    expect(text.split("\n")[0]).toBe("SSH Diagnostic Report for web:2222 (from ssh_config: 10.0.0.5:2222)");
  });

  it("keeps the plain header when nothing was resolved from config", async () => {
    machine();
    const text = (await tool("ssh_diagnose")({ host: "plain.test" })).content[0].text;
    expect(text.split("\n")[0]).toBe("SSH Diagnostic Report for plain.test:22");
  });
});

// ---------------------------------------------------------------------------
// Follow-ups: the alias is still a known_hosts name ssh_exec consults.
// buildHostVerifier (ssh.ts) checks the UNION of the caller's alias and the resolved
// HostName, so an entry recorded under `web` (what ssh_known_hosts_fix wrote before
// it resolved aliases) still verifies there. The diagnostics have to agree.
// ---------------------------------------------------------------------------

/** Like machine(), but `ssh-keygen -F/-R` hit exactly the spellings in `known`. */
function machineWithKnown(sshGOut: string, known: Set<string>) {
  machine((h) => (h === "web" ? { stdout: sshGOut } : { fail: true }));
  const base = execHandler;
  execHandler = (cmd, args) => {
    if (cmd === "ssh-keygen" && args[0] === "-F") {
      return known.has(args[1]) ? { stdout: `# Host ${args[1]} found: line 1\n${args[1]} ssh-ed25519 AAAA` } : {};
    }
    if (cmd === "ssh-keygen" && args[0] === "-R") {
      return known.has(args[1])
        ? { stdout: `# Host ${args[1]} found: line 1\n/home/u/.ssh/known_hosts updated.` }
        : { stdout: "" };
    }
    return base(cmd, args);
  };
}

const SSH_G_WEB_22 = "host web\nhostname 10.0.0.5\nport 22\nuser deploy\n";
const knownCheck = (r: Awaited<ReturnType<typeof diagnose>>) => r.checks.find((c) => c.name === "Known Hosts");

describe("F3 follow-up -- diagnose's known_hosts check accepts the alias entry ssh_exec accepts", () => {
  it("passes on an entry recorded under the alias `web` (port 22)", async () => {
    machineWithKnown(SSH_G_WEB_22, new Set(["web"]));
    const k = knownCheck(await diagnose("web"));
    expect(k?.status).toBe("ok");
    expect(k?.message).toMatch(/"web"/);
  });

  it("passes on `[web]:2222` when the config's Port is 2222", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["[web]:2222"]));
    expect(knownCheck(await diagnose("web"))?.status).toBe("ok");
  });

  it("a bare `web` entry on port 2222 only accepts, so it is still the port-22-only warning", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["web"]));
    const k = knownCheck(await diagnose("web"));
    expect(k?.status).toBe("warning");
    expect(k?.message).toMatch(/only for port 22/);
  });

  it("still passes on the resolved `[10.0.0.5]:2222` entry", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["[10.0.0.5]:2222"]));
    expect(knownCheck(await diagnose("web"))?.status).toBe("ok");
  });

  it("warns when neither the alias nor the resolved host is pinned", async () => {
    machineWithKnown(SSH_G_WEB, new Set());
    expect(knownCheck(await diagnose("web"))?.status).toBe("warning");
  });
});

describe("F3 follow-up -- ssh_known_hosts_fix retires a stale alias entry", () => {
  it("removes `[web]:2222` too, after the scan, and says so", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["[web]:2222"]));
    const result = await fixKnownHosts("web");
    const removes = calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R").map((c) => c.args[1]);
    expect(removes).toEqual(["[10.0.0.5]:2222", "[web]:2222"]);
    const scanAt = calls.findIndex((c) => c.cmd === "ssh-keyscan");
    const firstRemoveAt = calls.findIndex((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R");
    expect(scanAt).toBeLessThan(firstRemoveAt);
    expect(result.status).toBe("ok");
    expect(result.actions).toContain("Removed old host key for [web]:2222 (the ssh_config alias)");
  });

  it("never touches the alias's bare port-22 entry when fixing port 2222", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["web"]));
    await fixKnownHosts("web");
    const removes = calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R").map((c) => c.args[1]);
    expect(removes).not.toContain("web");
  });

  it("removes nothing under the alias when the scan fails", async () => {
    machineWithKnown(SSH_G_WEB, new Set(["[web]:2222"]));
    const base = execHandler;
    execHandler = (cmd, args) => (cmd === "ssh-keyscan" ? { fail: true } : base(cmd, args));
    expect((await fixKnownHosts("web")).status).toBe("error");
    expect(calls.some((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R")).toBe(false);
  });

  it("does not add an alias line when nothing was resolved from config", async () => {
    machineWithKnown(SSH_G_WEB, new Set());
    const result = await fixKnownHosts("plain.test");
    const removes = calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R").map((c) => c.args[1]);
    expect(removes).toEqual(["plain.test"]);
    expect(result.actions.join("\n")).not.toMatch(/alias/);
  });
});

// ssh_test used to skip `ssh -G` when the caller gave a port and the probe succeeded.
// It now resolves the target ONCE, before the probe, on every call: the probe verifies
// against the known_hosts files ssh -G names for the host (probeKnownHostsFiles), so a
// probe run without them can disagree with ssh_exec and with the advice. Correctness
// over one spawn. Reusing ssh.ts's sshConfigCache instead was rejected: ssh.ts imports
// this module (a cycle), its key carries the dialing login that ssh_test does not have,
// and a hit lives for the whole process -- ssh_test is the tool an operator re-runs right
// after editing ssh_config, and would keep reporting the old files.
describe("F3 follow-up -- ssh_test resolves ssh_config once, before the probe", () => {
  it("spawns exactly one `ssh -G` (with the caller's port), ahead of the probe, even when the probe succeeds", async () => {
    machine();
    expect((await testConnection("web", 2200)).message).toMatch(/^Connected to web:2200 /);
    const sshCalls = calls.filter((c) => c.cmd === "ssh");
    expect(sshCalls.map((c) => c.args[0] === "-G")).toEqual([true, false]);
    expect(sshCalls[0].args).toEqual(["-G", "-p", "2200", "--", "web"]);
  });
});
