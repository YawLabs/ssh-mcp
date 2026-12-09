import { existsSync, readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// checkGitSsh (ssh_git_check) passes the shared probe helpers what they now need:
//
//   - KnownHostsCommand: when the target's ssh -G names one, the probe switches it off
//     (probeOptions' disableKnownHostsCommand). checkGitSsh built its -o flags without
//     that argument, so on the no -F file path (no shell-safe temp dir) the operator's
//     KnownHostsCommand still ran for `ssh -T` -- a host-key source ssh_exec never reads.
//     probeSshConnection already passes it.
//   - the unisolated-hop note (runIsolatedSsh's sshGTarget): `ssh -T git@host` dials
//     with the login `git`, so a ProxyJump set in a `Match user git` block is the route
//     ssh took. The note's `ssh -G` ran with no -l and missed it.
// ---------------------------------------------------------------------------

interface Call {
  cmd: string;
  args: string[];
  configText?: string;
}

let calls: Call[] = [];
let sshG: (args: string[]) => string = () => "";
let sshT: () => string = () => "";

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      const f = args.indexOf("-F");
      const configText = f !== -1 && existsSync(args[f + 1]) ? readFileSync(args[f + 1], "utf8") : undefined;
      calls.push({ cmd, args, configText });
      if (cmd === "ssh" && args.includes("-G")) return sshG(args);
      if (cmd === "ssh" && args[0] === "-T") {
        // `ssh -T` exits 1 even on success and talks on stderr.
        throw Object.assign(new Error("Command failed"), { stdout: Buffer.from(""), stderr: Buffer.from(sshT()) });
      }
      throw Object.assign(new Error(`spawn ${cmd} ENOENT`), { code: "ENOENT" });
    },
  });
});

import { checkGitSsh } from "../env.js";

const GITHUB = "Hi jeffy! You've successfully authenticated, but GitHub does not provide shell access.";
const BASE = ["hostname github.com", "port 22", "user git", "userknownhostsfile ~/.ssh/known_hosts", ""];

const tCall = () => {
  const t = calls.filter((c) => c.cmd === "ssh" && c.args[0] === "-T");
  expect(t).toHaveLength(1);
  return t[0];
};
const oFlags = (args: string[]) => args.flatMap((a, i) => (args[i - 1] === "-o" ? [a] : []));

beforeEach(() => {
  calls = [];
  sshT = () => GITHUB;
  sshG = () => BASE.join("\n");
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
});
afterEach(() => vi.unstubAllEnvs());

describe("checkGitSsh switches off a configured KnownHostsCommand in its -o flags too", () => {
  it("no -F file: `-o KnownHostsCommand=none` is on the ssh -T argv", async () => {
    sshG = () => [...BASE, "knownhostscommand /usr/local/bin/kh %H"].join("\n");
    expect((await checkGitSsh("github.com", "git", [])).status).toBe("ok");
    const { args } = tCall();
    expect(args).not.toContain("-F");
    expect(oFlags(args)).toContain("KnownHostsCommand=none");
  });

  it("with a -F file the flag and the file agree", async () => {
    sshG = () => [...BASE, "knownhostscommand /usr/local/bin/kh %H"].join("\n");
    expect((await checkGitSsh("github.com")).status).toBe("ok");
    const { args, configText } = tCall();
    expect(oFlags(args)).toContain("KnownHostsCommand=none");
    if (configText !== undefined) expect(configText).toMatch(/^KnownHostsCommand none$/m);
  });

  it("no KnownHostsCommand configured: the keyword is not passed (an ssh older than 8.5 refuses it)", async () => {
    expect((await checkGitSsh("github.com", "git", [])).status).toBe("ok");
    expect(oFlags(tCall().args).some((o) => o.startsWith("KnownHostsCommand"))).toBe(false);
  });
});

describe("checkGitSsh's unisolated-hop note resolves with the login it dials as", () => {
  it("a ProxyJump set only for `Match user git` is named", async () => {
    sshG = (args) => {
      const i = args.indexOf("-l");
      const asGit = i !== -1 && args[i + 1] === "git";
      return [...BASE, ...(asGit ? ["proxyjump bastion.test"] : [])].join("\n");
    };
    const r = await checkGitSsh("github.com", "git", []);
    expect(r.status).toBe("ok");
    expect(r.message).toContain("the ProxyJump hop (bastion.test) could not be isolated");
    // Every ssh -G this check ran carried the login.
    const g = calls.filter((c) => c.cmd === "ssh" && c.args.includes("-G"));
    expect(g.length).toBeGreaterThan(0);
    for (const c of g) expect(c.args.slice(0, 3)).toEqual(["-G", "-l", "git"]);
  });

  it("a ProxyJump for another login only adds no note", async () => {
    sshG = (args) => {
      const i = args.indexOf("-l");
      const asDeploy = i !== -1 && args[i + 1] === "deploy";
      return [...BASE, ...(asDeploy ? ["proxyjump bastion.test"] : [])].join("\n");
    };
    const r = await checkGitSsh("github.com", "git", []);
    expect(r.message).not.toContain("could not be isolated");
  });
});
