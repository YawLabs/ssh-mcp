import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// loadKey's ssh-add invocation: argv, child env, and the passphrase refusal.
//
// Only the subprocess is fake (node:child_process), so the real runArgs builds
// the child env; the fake records it. `existsSync` is faked only for the
// leading-dash relative path, which cannot be created as an absolute one.
// ---------------------------------------------------------------------------

type Call = { cmd: string; args: string[]; env?: Record<string, string> };
let calls: Call[] = [];
let loadResult: { stdout?: string; stderr?: string; fail?: boolean; code?: string } = { stdout: "Identity added" };

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: { env?: Record<string, string> }) => {
      calls.push({ cmd, args, env: opts?.env });
      // A reachable agent holding one key, so loadKey gets past ensureAgentChannel.
      if (cmd === "ssh-add" && args[0] === "-l") return "256 SHA256:abc u@h (ED25519)";
      if (loadResult.fail) {
        const err = new Error("Command failed") as Error & { stdout?: Buffer; stderr?: Buffer; code?: string };
        err.stdout = Buffer.from(loadResult.stdout ?? "");
        err.stderr = Buffer.from(loadResult.stderr ?? "");
        if (loadResult.code) err.code = loadResult.code;
        throw err;
      }
      return loadResult.stdout ?? "";
    },
  });
});

const DASH_KEY = "-D";
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    existsSync: (p: unknown) => p === DASH_KEY || p === "/keys/id_ed25519" || actual.existsSync(p as string),
  };
});

import { loadKey } from "../env.js";

const loadCall = () => calls.find((c) => c.cmd === "ssh-add" && c.args[0] !== "-l");

beforeEach(() => {
  calls = [];
  loadResult = { stdout: "Identity added" };
  vi.stubEnv("SSH_AUTH_SOCK", "/tmp/loadkey-agent.sock");
});
afterEach(() => vi.unstubAllEnvs());

describe("loadKey's ssh-add invocation", () => {
  it("ends option parsing with `--` before the key path", async () => {
    expect((await loadKey("/keys/id_ed25519")).status).toBe("ok");
    expect(loadCall()?.args).toEqual(["--", "/keys/id_ed25519"]);
  });

  it("never lets a path that starts with '-' be read as an ssh-add option", async () => {
    // Without `--`, "-D" is ssh-add's "delete ALL identities from the agent".
    await loadKey(DASH_KEY);
    const args = loadCall()?.args ?? [];
    expect(args).toEqual(["--", DASH_KEY]);
    expect(args.indexOf("--")).toBeLessThan(args.indexOf(DASH_KEY));
  });

  it("sets SSH_ASKPASS_REQUIRE=never so a passphrased key cannot launch a GUI askpass", async () => {
    await loadKey("/keys/id_ed25519");
    expect(loadCall()?.env?.SSH_ASKPASS_REQUIRE).toBe("never");
  });

  it("keeps the agent channel's SSH_AUTH_SOCK in the same child env", async () => {
    await loadKey("/keys/id_ed25519");
    expect(loadCall()?.env?.SSH_AUTH_SOCK).toBe("/tmp/loadkey-agent.sock");
  });

  it("tells the user to run ssh-add themselves when the key needs a passphrase", async () => {
    // Measured: MSYS ssh-add with SSH_ASKPASS_REQUIRE=never and an empty stdin exits 1
    // having printed only the prompt.
    loadResult = { fail: true, stderr: "Enter passphrase for /keys/id_ed25519: " };
    const r = await loadKey("/keys/id_ed25519");
    expect(r.status).toBe("error");
    expect(r.message).toContain("passphrase");
    expect(r.message).toContain("cannot enter a passphrase");
    expect(r.message).toContain("ssh-add /keys/id_ed25519");
  });

  it("spells the manual command with `--` for a dash path, so copying it is safe", async () => {
    loadResult = { fail: true, stderr: `Enter passphrase for ${DASH_KEY}: ` };
    expect((await loadKey(DASH_KEY)).message).toContain(`ssh-add -- ${DASH_KEY}`);
  });

  it("reads a timeout as a likely passphrase prompt on a terminal, not a bare 'timed out'", async () => {
    // With SSH_ASKPASS_REQUIRE=never, OpenSSH's readpassphrase() opens /dev/tty before
    // stdin: a server that still has a controlling terminal prompts THERE, outside the
    // captured output, and runArgs kills ssh-add at its timeout with nothing to match.
    loadResult = { fail: true, code: "ETIMEDOUT" };
    const r = await loadKey("/keys/id_ed25519");
    expect(r.status).toBe("error");
    expect(r.message).toContain("did not finish");
    expect(r.message).toContain("passphrase");
    expect(r.message).toContain("ssh-add /keys/id_ed25519");
  });
});
