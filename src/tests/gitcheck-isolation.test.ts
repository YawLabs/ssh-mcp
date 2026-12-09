import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// ssh_git_check must not write known_hosts.
//
// checkGitSsh used to run a plain `ssh -T -o ConnectTimeout=5 -o BatchMode=yes --
// git@github.com`, with none of the diagnostic probe's known_hosts isolation. Under
// an operator ssh_config of `StrictHostKeyChecking accept-new` that pinned github.com
// into ~/.ssh/known_hosts, and a default UpdateHostKeys could rewrite entries --
// breaking the invariant that ssh_known_hosts_fix is the ONLY tool that writes the
// file. It now runs with exactly the probe's options (probeOptions) and the probe's
// generated -F file (so a ProxyJump hop is covered too).
// ---------------------------------------------------------------------------

interface Call {
  cmd: string;
  args: string[];
  /** The -F file's contents, read WHILE ssh ran (it is deleted afterwards). */
  configText?: string;
}

let calls: Call[] = [];
let sshSays: (args: string[]) => { ok: boolean; text: string } = () => ({ ok: false, text: "" });
let useRealExec = false;

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: unknown) => {
      if (useRealExec) return actual.execFileSync(cmd, args, opts as never);
      const f = args.indexOf("-F");
      const configText = f !== -1 && existsSync(args[f + 1]) ? readFileSync(args[f + 1], "utf8") : undefined;
      calls.push({ cmd, args, configText });
      // `ssh -G` (resolveScanTarget / the unisolated-hop note) is not the check itself.
      if (args.includes("-G")) {
        throw Object.assign(new Error("Command failed"), { stdout: Buffer.from(""), stderr: Buffer.from("no -G") });
      }
      const r = sshSays(args);
      if (r.ok) return r.text;
      // `ssh -T` exits 1 even on success and talks on stderr.
      throw Object.assign(new Error("Command failed"), { stdout: Buffer.from(""), stderr: Buffer.from(r.text) });
    },
  });
});

import {
  keyscanCommand,
  PROBE_PIN_FILES,
  probeConfigIncludes,
  probeConfigText,
  probeOptions,
  replaceHostKeyCommand,
  windowsSshIsPosixBuild,
} from "../diagnose.js";
import { checkGitSsh } from "../env.js";

const GITHUB = "Hi jeffy! You've successfully authenticated, but GitHub does not provide shell access.";

beforeEach(() => {
  calls = [];
  useRealExec = false;
  sshSays = () => ({ ok: false, text: GITHUB });
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
});
afterEach(() => vi.unstubAllEnvs());

/** The one `ssh -T` call checkGitSsh made (not an `ssh -G` lookup). */
function gitCall(): Call {
  const c = calls.filter((x) => x.cmd === "ssh" && x.args[0] === "-T");
  expect(c).toHaveLength(1);
  return c[0];
}

function oFlags(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) if (args[i] === "-o") out.push(args[i + 1]);
  return out;
}

describe("checkGitSsh runs with the probe's known_hosts isolation", () => {
  for (const strict of [false, true]) {
    it(`passes exactly the probe's -o options and a -F file (strict=${strict})`, async () => {
      vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", strict ? "1" : "");
      expect((await checkGitSsh("github.com")).status).toBe("ok");
      const { args, configText } = gitCall();
      expect(args[0]).toBe("-T");
      expect(oFlags(args)).toEqual(probeOptions(PROBE_PIN_FILES, strict).map(([k, v]) => `${k}=${v}`));
      expect(oFlags(args)).toContain(`StrictHostKeyChecking=${strict ? "yes" : "accept-new"}`);
      expect(oFlags(args)).toContain("ConnectTimeout=5");
      expect(oFlags(args)).toContain("BatchMode=yes");
      expect(oFlags(args)).toContain("UpdateHostKeys=no");
      expect(oFlags(args)).toContain("GlobalKnownHostsFile=/dev/null");
      expect(oFlags(args).find((o) => o.startsWith("UserKnownHostsFile="))).toMatch(/^UserKnownHostsFile=\/dev\/null /);
      // -F carries the same options to a ProxyJump hop.
      expect(args).toContain("-F");
      expect(configText).toBe(probeConfigText(probeConfigIncludes(), PROBE_PIN_FILES, strict));
      // `--` still ends option parsing right before the target.
      expect(args.slice(-2)).toEqual(["--", "git@github.com"]);
    });
  }

  it("removes the generated -F file afterwards", async () => {
    await checkGitSsh("github.com");
    const { args, configText } = gitCall();
    expect(args).toContain("-F");
    expect(configText).toBeTruthy();
    const cfg = args[args.indexOf("-F") + 1];
    expect(existsSync(cfg)).toBe(false);
  });

  it("removes it even when ssh fails", async () => {
    sshSays = () => ({ ok: false, text: "git@github.com: Permission denied (publickey)." });
    expect((await checkGitSsh("github.com")).status).toBe("error");
    const { args, configText } = gitCall();
    expect(configText).toBeTruthy();
    expect(existsSync(args[args.indexOf("-F") + 1])).toBe(false);
  });

  it("keeps the -o isolation when no shell-safe -F path is available", async () => {
    expect((await checkGitSsh("github.com", "git", [])).status).toBe("ok");
    const { args } = gitCall();
    expect(args).not.toContain("-F");
    expect(oFlags(args)).toEqual(probeOptions(PROBE_PIN_FILES, false).map(([k, v]) => `${k}=${v}`));
  });

  it("still rejects a bad user or host before spawning anything", async () => {
    expect((await checkGitSsh("github.com", "-oProxyCommand=x")).status).toBe("error");
    expect((await checkGitSsh("github.com; id")).status).toBe("error");
    expect(calls).toHaveLength(0);
  });
});

describe("checkGitSsh host-key outcomes", () => {
  it("a changed key names the cause and gives the platform-aware replace command", async () => {
    sshSays = () => ({
      ok: false,
      text: "Host key for github.com has changed and you have requested strict checking.\nHost key verification failed.",
    });
    const r = await checkGitSsh("github.com");
    expect(r.status).toBe("error");
    expect(r.message).toContain("Host key verification failed for github.com");
    expect(r.message).toMatch(/changed/);
    expect(r.message).toContain(replaceHostKeyCommand("github.com", 22));
  });

  it("a strict-mode refusal of an unpinned host says so and gives the keyscan command", async () => {
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    sshSays = () => ({
      ok: false,
      text: "No ED25519 host key is known for github.com and you have requested strict checking.\nHost key verification failed.",
    });
    const r = await checkGitSsh("github.com");
    expect(r.status).toBe("error");
    expect(r.message).toContain("github.com");
    expect(r.message).toContain("SSH_MCP_STRICT_HOSTKEYS");
    expect(r.message).toContain(keyscanCommand("github.com", 22));
  });

  it("a strict refusal of a different name (a ProxyJump hop) is attributed to that name", async () => {
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    sshSays = () => ({
      ok: false,
      text: "No ED25519 host key is known for bastion.test and you have requested strict checking.\nHost key verification failed.",
    });
    expect((await checkGitSsh("github.com")).message).toContain('"bastion.test"');
  });
});

describe("checkGitSsh success parsing is unchanged", () => {
  it.each([
    [GITHUB, "jeffy"],
    ["Welcome to GitLab, @jeff-yaw!", "jeff-yaw"],
    ["logged in as jeffy.", "jeffy"],
  ])("%s", async (text, who) => {
    sshSays = () => ({ ok: false, text });
    const r = await checkGitSsh("git.example.test");
    expect(r.status).toBe("ok");
    expect(r.authenticatedAs).toBe(who);
  });
});

// ---------------------------------------------------------------------------
// Live and hermetic: the options checkGitSsh actually generated, fed to a real
// `ssh -G` with a user config that says `StrictHostKeyChecking no`, its own
// UserKnownHostsFile and `UpdateHostKeys yes`, resolve to the null-device-first known_hosts list and
// UpdateHostKeys no. `ssh -G` connects nowhere; the Include points at a temp file
// rather than ~/.ssh/config.
// ---------------------------------------------------------------------------
const hasSsh = spawnSync("ssh", ["-V"], { stdio: "ignore", windowsHide: true }).status === 0;

describe.skipIf(!hasSsh)("checkGitSsh's -F file against a real ssh -G", () => {
  it("overrides the user's StrictHostKeyChecking / UserKnownHostsFile / UpdateHostKeys", async (ctx) => {
    await checkGitSsh("github.com");
    const generated = gitCall().configText;
    if (!generated) return ctx.skip();
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-gitcheck-"));
    useRealExec = true;
    try {
      const userCfg = join(dir, "user_config");
      writeFileSync(
        userCfg,
        "StrictHostKeyChecking no\nUserKnownHostsFile ~/.ssh/known_hosts\nHost *\n  UpdateHostKeys yes\n",
        { mode: 0o600 },
      );
      let include = userCfg.replace(/\\/g, "/");
      if (process.platform === "win32" && windowsSshIsPosixBuild()) {
        include = include.replace(/^([A-Za-z]):/, (_, d: string) => `/${d.toLowerCase()}`);
      }
      const options = generated.split("\n").filter((l) => l && !l.startsWith("Include"));
      const cfg = join(dir, "ssh_config");
      writeFileSync(cfg, `${[...options, `Include ${include}`].join("\n")}\n`, { mode: 0o600 });
      let out: string;
      try {
        out = execFileSync("ssh", ["-G", "-F", cfg.replace(/\\/g, "/"), "github.com"], {
          encoding: "utf8",
          windowsHide: true,
        });
      } catch (e) {
        if (/Bad owner or permissions/.test(String((e as { stderr?: unknown }).stderr ?? e))) return ctx.skip();
        throw e;
      }
      expect(out).toMatch(/^userknownhostsfile \/dev\/null /m);
      expect(out).toMatch(/^globalknownhostsfile \/dev\/null$/m);
      expect(out).toMatch(/^updatehostkeys (no|false)$/m);
      expect(out).toMatch(/^stricthostkeychecking accept-new$/m);
      expect(out).toMatch(/^batchmode yes$/m);
    } finally {
      useRealExec = false;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
