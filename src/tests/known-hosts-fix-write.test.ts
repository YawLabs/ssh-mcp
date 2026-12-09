import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// ssh_known_hosts_fix's WRITE half, against a real temp directory.
//
// Two ways the fix used to go wrong at the very end:
//   - ssh-keyscan wrote only its `# host:22 SSH-2.0-...` banner comments to stdout and
//     exited 0. The scan-first guard looked only at the exit code and a non-empty
//     stdout, so the old key was REMOVED, nothing was appended, and the tool still said
//     "Host key refreshed" -- a pinned host silently lost its MITM protection.
//   - the known_hosts file's directory did not exist (a fresh machine with no ~/.ssh,
//     or a UserKnownHostsFile in a missing dir): appendFileSync creates the file but not
//     its directory, so the tool failed with ENOENT and the host could never be pinned.
//
// Only the subprocesses are faked: `ssh -G` (naming a known_hosts path under a temp dir),
// ssh-keyscan and ssh-keygen. The write itself hits the real filesystem.
// ---------------------------------------------------------------------------

const state = vi.hoisted(() => ({
  sshG: "",
  keyscan: "",
  calls: [] as Array<{ cmd: string; args: string[] }>,
}));

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      state.calls.push({ cmd, args });
      if (cmd === "ssh" && args.includes("-G")) return state.sshG;
      if (cmd === "ssh-keyscan") return state.keyscan;
      // ssh-keygen -R / -F: nothing pinned yet. Exit 0, empty stdout (a real miss).
      if (cmd === "ssh-keygen") return "";
      throw Object.assign(new Error(`unexpected subprocess ${cmd}`), {
        stdout: Buffer.from(""),
        stderr: Buffer.from(""),
      });
    },
  });
});

import { fixKnownHosts } from "../env.js";

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ssh-mcp-khfix-"));
  state.calls = [];
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const sshGFor = (knownHosts: string) =>
  ["hostname web.example.com", "port 22", `userknownhostsfile ${knownHosts.replace(/\\/g, "/")}`, ""].join("\n");

describe("ssh_known_hosts_fix writes a key only when it has one, wherever the file lives", () => {
  it("creates a missing known_hosts directory instead of failing with ENOENT", async () => {
    const knownHosts = join(dir, "no-such-dir", "nested", "known_hosts");
    state.sshG = sshGFor(knownHosts);
    state.keyscan = "|1|abc=|def= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKE\n";

    const result = await fixKnownHosts("web.example.com");

    expect(result.status, result.message).toBe("ok");
    expect(existsSync(knownHosts)).toBe(true);
    expect(readFileSync(knownHosts, "utf8")).toContain("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKE");
  });

  it("treats a scan that printed only '#' banner lines as a failed scan: nothing removed, nothing written", async () => {
    const knownHosts = join(dir, "known_hosts");
    state.sshG = sshGFor(knownHosts);
    // What OpenSSH_10.6p2's ssh-keyscan puts on STDOUT for a host whose banner arrived but
    // whose key exchange produced no key -- and a build that exits 0 for that.
    state.keyscan = "# web.example.com:22 SSH-2.0-OpenSSH_9.6\n# web.example.com:22 SSH-2.0-OpenSSH_9.6\n";

    const result = await fixKnownHosts("web.example.com");

    expect(result.status).toBe("error");
    expect(result.message).toContain("known_hosts was left unchanged");
    expect(result.message).not.toContain("refreshed");
    // The old pin must survive: no `ssh-keygen -R` ran.
    expect(state.calls.some((c) => c.cmd === "ssh-keygen" && c.args[0] === "-R")).toBe(false);
    expect(existsSync(knownHosts)).toBe(false);
  });
});
