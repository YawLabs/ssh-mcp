import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// Keys that live in an agent or outside ~/.ssh are a normal, working setup.
//
// checkSshKeys reported ERROR ("Generate one: ssh-keygen ...") whenever ~/.ssh held no
// private-key file: a 1Password / Bitwarden / Secretive / gpg-agent user keeps only
// *.pub there, and an IdentityFile can live anywhere. ssh_diagnose then said "Overall:
// ERROR" and suggested generating a new key for a host every ssh_exec reached. Likewise
// an unset SSH_AUTH_SOCK on POSIX was an error even with a key file on disk, or with an
// IdentityAgent in ssh_config, which is what the connection uses.
//
// A real temp HOME; only the subprocesses are faked.
// ---------------------------------------------------------------------------

type FakeRun = { stdout?: string; stderr?: string; fail?: boolean };
let execHandler: (cmd: string, args: string[]) => FakeRun = () => ({ fail: true, stderr: "unscripted" });

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      const r = execHandler(cmd, args);
      if (r.fail) {
        throw Object.assign(new Error("Command failed"), {
          stdout: Buffer.from(r.stdout ?? ""),
          stderr: Buffer.from(r.stderr ?? ""),
        });
      }
      return r.stdout ?? "";
    },
  });
});

const { checkSshKeys, diagnose, scanPrivateKeyFiles } = await import("../diagnose.js");

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const realPlatform = Object.getOwnPropertyDescriptor(process, "platform");
const setPlatform = (value: NodeJS.Platform) =>
  Object.defineProperty(process, "platform", { value, configurable: true });

let home = "";
let sshDir = "";
let sshG = "";
let agent: FakeRun = { stdout: "256 SHA256:abc op-key (ED25519)" };

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "ssh-mcp-keys-"));
  sshDir = join(home, ".ssh");
  mkdirSync(sshDir);
  writeFileSync(join(sshDir, "id_ed25519.pub"), "ssh-ed25519 AAAA op-key\n");
  vi.stubEnv("HOME", home);
  vi.stubEnv("USERPROFILE", home);
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
  setPlatform("linux");
  sshG = "hostname web.test\nport 22\n";
  agent = { stdout: "256 SHA256:abc op-key (ED25519)" };
  execHandler = (cmd, args) => {
    if (cmd === "ssh-add") return agent;
    if (cmd === "ssh" && args[0] === "-G") return { stdout: sshG };
    if (cmd === "ssh") return { stdout: "SSH_OK" };
    return { fail: true, stderr: "" }; // ssh-keygen -F: not pinned
  };
});
afterEach(() => {
  vi.unstubAllEnvs();
  if (realPlatform) Object.defineProperty(process, "platform", realPlatform);
  rmSync(home, { recursive: true, force: true });
});

const check = (report: { checks: Array<{ name: string; status: string; message: string }> }, name: string) =>
  report.checks.find((c) => c.name === name) as { status: string; message: string };
const GENERATE = 'Generate a key: ssh-keygen -t ed25519 -C "your@email.com"';

describe("SSH Keys when ~/.ssh holds no private key file", () => {
  it("the agent holds keys: ok, and no suggestion to generate a key", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/op-agent.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("ok");
    expect(check(report, "SSH Keys").status).toBe("ok");
    expect(check(report, "SSH Keys").message).toMatch(/agent/);
    expect(report.suggestions).not.toContain(GENERATE);
    expect(report.overall).not.toBe("error");
  });

  it("ssh_config's IdentityFile names a key outside ~/.ssh: ok, naming it", async () => {
    const elsewhere = join(home, "vault");
    mkdirSync(elsewhere);
    writeFileSync(join(elsewhere, "work_key"), KEY);
    sshG = `hostname web.test\nidentityfile ${join(elsewhere, "work_key").replace(/\\/g, "/")}\n`;
    agent = { fail: true, stderr: "Could not open a connection to your authentication agent." };
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("ok");
    expect(check(report, "SSH Keys").message).toContain("work_key");
    expect(report.suggestions).not.toContain(GENERATE);
  });

  it("an IdentityAgent in ssh_config: a warning, not an error, for both checks", async () => {
    sshG = "hostname web.test\nidentityagent ~/.1password/agent.sock\n";
    vi.stubEnv("SSH_AUTH_SOCK", "");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("warning");
    expect(check(report, "SSH Keys").message).toContain("IdentityAgent");
    expect(check(report, "SSH Agent").status).toBe("warning");
    expect(check(report, "SSH Agent").message).toContain("IdentityAgent");
    expect(report.suggestions).not.toContain(GENERATE);
  });

  it("no key anywhere and no agent: still an error, with the generate suggestion", async () => {
    agent = { fail: true, stderr: "Could not open a connection to your authentication agent." };
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("error");
    expect(report.suggestions).toContain(GENERATE);
    expect(report.overall).toBe("error");
  });

  it("an IdentityFile that is a .pub or unreadable does not count", async () => {
    sshG = `hostname web.test\nidentityfile ${join(sshDir, "id_ed25519.pub").replace(/\\/g, "/")}\nidentityfile /nonexistent/key\n`;
    agent = { fail: true, stderr: "Could not open a connection to your authentication agent." };
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    expect(check(await diagnose("web.test"), "SSH Keys").status).toBe("error");
  });

  it("checkSshKeys() on its own keeps its old answer", () => {
    expect(checkSshKeys().status).toBe("error");
  });
});

describe("SSH Agent on POSIX with SSH_AUTH_SOCK unset", () => {
  it("a key file on disk makes it a warning, not an error, with no start-agent suggestion", async () => {
    writeFileSync(join(sshDir, "id_ed25519"), KEY);
    vi.stubEnv("SSH_AUTH_SOCK", "");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("warning");
    expect(check(report, "SSH Agent").message).toContain("SSH_AUTH_SOCK is not set");
    expect(report.suggestions).not.toContain('Start ssh-agent: eval "$(ssh-agent -s)"');
  });

  it("with nothing on disk it stays an error", async () => {
    vi.stubEnv("SSH_AUTH_SOCK", "");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("error");
    expect(report.suggestions).toContain('Start ssh-agent: eval "$(ssh-agent -s)"');
  });
});

describe("SSH Agent with SSH_AUTH_SOCK set but dead", () => {
  it("stays an error, with the start-agent suggestion, even with a usable key file", async () => {
    writeFileSync(join(sshDir, "id_ed25519"), KEY);
    agent = { fail: true, stderr: "Could not open a connection to your authentication agent." };
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("error");
    expect(report.suggestions).toContain('Start ssh-agent: eval "$(ssh-agent -s)"');
  });
});

// IdentityAgent read the way the connection path (resolveAgentSocket, ssh.ts) reads it.
describe("IdentityAgent values the connection resolves specially", () => {
  const DEAD = { fail: true, stderr: "Could not open a connection to your authentication agent." };

  it("`none`: the SSH_AUTH_SOCK agent's keys are not offered, so no key is an error", async () => {
    sshG = "hostname web.test\nidentityagent none\n";
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/op-agent.sock"); // live agent holding keys
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("error");
    expect(report.suggestions).toContain(GENERATE);
  });

  it("`$SSH_AUTH_SOCK` is the env agent: a dead one stays an error for both checks", async () => {
    sshG = "hostname web.test\nidentityagent $SSH_AUTH_SOCK\n";
    agent = DEAD;
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("error");
    expect(check(report, "SSH Agent").message).not.toContain("IdentityAgent");
    expect(check(report, "SSH Keys").status).toBe("error");
    expect(report.suggestions).toContain('Start ssh-agent: eval "$(ssh-agent -s)"');
    expect(report.suggestions).toContain(GENERATE);
  });

  it("`$SSH_AUTH_SOCK` with a live agent still credits its keys", async () => {
    sshG = "hostname web.test\nidentityagent $SSH_AUTH_SOCK\n";
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/op-agent.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("ok");
  });

  it("an unset `$NAME` means no agent at all: no 'connections offer its keys'", async () => {
    vi.stubEnv("SSH_MCP_TEST_UNSET_AGENT", "");
    sshG = "hostname web.test\nidentityagent $SSH_MCP_TEST_UNSET_AGENT\n";
    agent = DEAD;
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/dead.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("error");
    expect(check(report, "SSH Keys").message).not.toContain("IdentityAgent");
    expect(check(report, "SSH Agent").message).not.toContain("IdentityAgent");
  });

  it("a set `$NAME` is that agent: a warning naming the variable and its socket", async () => {
    vi.stubEnv("SSH_MCP_TEST_OTHER_AGENT", "/tmp/other.sock");
    sshG = "hostname web.test\nidentityagent $SSH_MCP_TEST_OTHER_AGENT\n";
    agent = DEAD;
    vi.stubEnv("SSH_AUTH_SOCK", "");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("warning");
    expect(check(report, "SSH Keys").message).toContain("/tmp/other.sock");
    expect(check(report, "SSH Agent").status).toBe("warning");
  });

  it("a host with its own IdentityAgent is not credited with the SSH_AUTH_SOCK agent's keys", async () => {
    sshG = "hostname web.test\nidentityagent ~/.1password/agent.sock\n";
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/op-agent.sock"); // live, holds keys -- but not offered
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("warning");
    expect(check(report, "SSH Keys").message).toContain("IdentityAgent");
  });

  // resolveAgentSocket reads `$SSH_AUTH_SOCK` as a plain variable: unset means NO agent,
  // with no fall back to the Windows pipe (only the bare keyword / unset IdentityAgent
  // gets that). checkSshAgent probed the pipe, so crediting its keys was a false OK.
  it("win32: `$SSH_AUTH_SOCK` with SSH_AUTH_SOCK unset offers no agent, so the pipe's keys are not credited", async () => {
    setPlatform("win32");
    sshG = "hostname web.test\nidentityagent $SSH_AUTH_SOCK\n";
    vi.stubEnv("SSH_AUTH_SOCK", ""); // the pipe answers (agent holds keys)
    const report = await diagnose("web.test");
    expect(check(report, "SSH Agent").status).toBe("ok");
    expect(check(report, "SSH Keys").status).toBe("error");
    expect(report.suggestions).toContain(GENERATE);
  });

  it("win32: an IdentityAgent naming the default pipe (any spelling) is the agent the check probed", async () => {
    setPlatform("win32");
    vi.stubEnv("SSH_AUTH_SOCK", "");
    for (const spelling of ["\\\\.\\pipe\\openssh-ssh-agent", "//./pipe/OpenSSH-SSH-Agent"]) {
      sshG = `hostname web.test\nidentityagent ${spelling}\n`;
      const report = await diagnose("web.test");
      expect(check(report, "SSH Keys").status, spelling).toBe("ok");
      expect(check(report, "SSH Keys").message, spelling).toMatch(/agent holds keys/);
    }
  });

  it("an IdentityAgent path equal to SSH_AUTH_SOCK is the env agent", async () => {
    sshG = "hostname web.test\nidentityagent /tmp/op-agent.sock\n";
    vi.stubEnv("SSH_AUTH_SOCK", "/tmp/op-agent.sock");
    const report = await diagnose("web.test");
    expect(check(report, "SSH Keys").status).toBe("ok");
    expect(check(report, "SSH Keys").message).toMatch(/agent holds keys/);
  });
});

describe("the ~/.ssh key scan reads a bounded amount", () => {
  it("skips a large stray file instead of reading it whole", () => {
    writeFileSync(join(sshDir, "id_ed25519"), KEY);
    // A 2 MiB "backup" that happens to carry the marker: never a key, never read whole.
    writeFileSync(join(sshDir, "backup.tar"), Buffer.concat([Buffer.alloc(2 * 1024 * 1024, 0x41), Buffer.from(KEY)]));
    expect(scanPrivateKeyFiles(sshDir).map((c) => c.name)).toEqual(["id_ed25519"]);
  });

  it("a large real-world key (16384-bit RSA PEM is ~13 KB) is still found", () => {
    const body = "A".repeat(64);
    const big = `-----BEGIN RSA PRIVATE KEY-----\n${`${body}\n`.repeat(200)}-----END RSA PRIVATE KEY-----\n`;
    writeFileSync(join(sshDir, "id_rsa"), big);
    expect(scanPrivateKeyFiles(sshDir).map((c) => c.name)).toEqual(["id_rsa"]);
  });
});
