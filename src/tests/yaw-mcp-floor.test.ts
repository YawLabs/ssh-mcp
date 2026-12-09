import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// The same two-level hop src/tests/oam-floor.test.ts uses. The subject lives in
// scripts/, which tsconfig does not include, so it is exercised as a child process.
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CHECKER = join(repoRoot, "scripts", "check-yaw-mcp-floor.mjs");

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

/** A synthetic repo carrying only the files the checker reads. */
function fixture(files: { compliance?: string; readme?: string; claudeMd?: string }): string {
  const root = mkdtempSync(join(tmpdir(), "ssh-mcp-yaw-floor-"));
  dirs.push(root);
  const devDependencies = files.compliance === undefined ? {} : { "@yawlabs/mcp-compliance": files.compliance };
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "fixture", devDependencies }));
  if (files.readme !== undefined) writeFileSync(join(root, "README.md"), files.readme);
  if (files.claudeMd !== undefined) writeFileSync(join(root, "CLAUDE.md"), files.claudeMd);
  return root;
}

/** Offline on purpose: these cases are about drift, not the registry. */
function runChecker(root: string): { code: number | null; out: string } {
  const r = spawnSync(process.execPath, [CHECKER, "--offline", "--root", root], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

describe("the Yaw MCP floor is consistent across this repo", () => {
  it("the real repo agrees with itself", () => {
    const r = runChecker(repoRoot);
    expect(r.code, `check-yaw-mcp-floor reported drift in this repo:\n${r.out}`).toBe(0);
    expect(r.out).toMatch(/no drift/);
  });
});

describe("check-yaw-mcp-floor catches drift", () => {
  it("passes a tree with the pinned range and a current claim", () => {
    const root = fixture({ compliance: "0.21.5", readme: "Tested with Yaw MCP 1.2.7 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(0);
  });

  it("flags a @yawlabs/mcp-compliance devDependency on another range", () => {
    const root = fixture({ compliance: "^0.19.0" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: package\.json pins @yawlabs\/mcp-compliance \^0\.19\.0/);
  });

  // Yaw MCP 1.2.7 pins mcp-compliance EXACTLY, so a caret on the same version (or the
  // old floor's ^0.20.4) still grades with a different line than yaw-mcp does.
  it.each(["^0.21.5", "^0.20.4"])("flags %s against the exact 0.21.5 pin", (range) => {
    const r = runChecker(fixture({ compliance: range }));
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: package\.json pins @yawlabs\/mcp-compliance/);
  });

  it("does not require the devDependency at all", () => {
    const r = runChecker(fixture({ readme: "Tested with Yaw MCP 1.2.7 or newer.\n" }));
    expect(r.code, r.out).toBe(0);
  });

  it("flags a README claim naming the previous floor, with file and line", () => {
    const root = fixture({ compliance: "0.21.5", readme: "# x\n\nTested with Yaw MCP 1.1.18 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:3 +says 1\.1\.18/);
  });

  it("flags a stale yaw-mcp claim in CLAUDE.md", () => {
    const root = fixture({ claudeMd: "Needs yaw-mcp 1.0.17 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/CLAUDE\.md:1 +says 1\.0\.17/);
  });

  it("does NOT flag historical mentions of older releases", () => {
    const root = fixture({
      readme:
        "Cutting @yawlabs/mcp 1.0.17 moved the grader.\n" +
        "0.20.2 is the one Yaw MCP 1.1.12 requires.\n" +
        "Yaw MCP keeps the first 100,000 bytes by default.\n" +
        "yaw-mcp set ssh env.SSH_MCP_STRICT_HOSTKEYS 1\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(0);
  });
});
