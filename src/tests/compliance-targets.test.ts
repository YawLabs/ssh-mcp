import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

// What scripts/check-compliance.mjs grades, and how it words a failure. The
// grader run itself happens in release.sh; these pin the pure decisions.
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
type Target = { label: string; argv: string[]; env: Record<string, string | undefined> };
const gate = (await import(pathToFileURL(join(repoRoot, "scripts", "check-compliance.mjs")).href)) as {
  complianceTargets: (root: string, opts: { oamAtFloor: boolean }) => Target[];
  failureMessage: (r: { ok: boolean; status: number | null; signal?: string | null; error?: unknown }) => string | null;
};

describe("compliance gate: what is graded", () => {
  it("grades the published launcher, not only dist/index.js", () => {
    // What `npx @yawlabs/ssh-mcp` runs is bin/ssh-mcp.mjs, and under the default
    // `auto` that spawns oam whenever a usable one exists. Grading only
    // `node dist/index.js` never exercised the launcher's stdio handling, its
    // argv forwarding or the oam runtime.
    const targets = gate.complianceTargets(repoRoot, { oamAtFloor: false });
    const argvs = targets.map((t) => t.argv);
    expect(argvs).toContainEqual([process.execPath, join(repoRoot, "dist", "index.js")]);
    const launcher = targets.find((t) => t.argv[1] === join(repoRoot, "bin", "ssh-mcp.mjs"));
    expect(launcher, JSON.stringify(targets)).toBeTruthy();
    // The default runtime: SSH_MCP_RUNTIME is cleared, not inherited from the
    // shell that runs the release.
    expect(launcher?.env).toHaveProperty("SSH_MCP_RUNTIME", undefined);
    expect(targets.some((t) => t.env.SSH_MCP_RUNTIME === "oam")).toBe(false);
  });

  it("adds an SSH_MCP_RUNTIME=oam pass when an oam at the floor is available", () => {
    const targets = gate.complianceTargets(repoRoot, { oamAtFloor: true });
    const oam = targets.filter((t) => t.env.SSH_MCP_RUNTIME === "oam");
    expect(oam).toHaveLength(1);
    expect(oam[0].argv).toEqual([process.execPath, join(repoRoot, "bin", "ssh-mcp.mjs")]);
  });
});

describe("compliance gate: failure wording", () => {
  it("passes a grade-A report with a clean exit", () => {
    expect(gate.failureMessage({ ok: true, status: 0 })).toBeNull();
  });

  it("says 'below grade A' only when the grade is below A", () => {
    expect(gate.failureMessage({ ok: false, status: 1 })).toMatch(/below grade A \(exit 1\)/);
  });

  it("reports a non-zero or killed grader as such, not as a grade failure", () => {
    // A grade-A report followed by a timeout kill (status null) or a crash in
    // teardown was reported as "below grade A", sending the user after
    // compliance failures that do not exist.
    const killed = gate.failureMessage({
      ok: true,
      status: null,
      signal: "SIGTERM",
      error: Object.assign(new Error("spawnSync node ETIMEDOUT"), { code: "ETIMEDOUT" }),
    });
    expect(killed).not.toMatch(/below grade/);
    expect(killed).toMatch(/grade A/);
    expect(killed).toMatch(/was killed by SIGTERM/);
    expect(killed, "a signal kill has no exit status to quote").not.toMatch(/null/);
    expect(killed).toMatch(/ETIMEDOUT/);
    const killedBelow = gate.failureMessage({ ok: false, status: null, signal: "SIGKILL" });
    expect(killedBelow).toMatch(/below grade A \(killed by SIGKILL\)/);
    expect(killedBelow).not.toMatch(/null/);
    const crashed = gate.failureMessage({ ok: true, status: 3 });
    expect(crashed).not.toMatch(/below grade/);
    expect(crashed).toMatch(/exited 3/);
  });
});
