import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
    const root = fixture({ compliance: "0.21.5", readme: "Tested with Yaw MCP 1.2.13 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(0);
  });

  it("flags a @yawlabs/mcp-compliance devDependency on another range", () => {
    const root = fixture({ compliance: "^0.19.0" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: package\.json pins @yawlabs\/mcp-compliance \^0\.19\.0/);
  });

  // Yaw MCP 1.2.13 pins mcp-compliance EXACTLY, so a caret on the same version (or the
  // old floor's ^0.20.4) still grades with a different line than yaw-mcp does.
  it.each(["^0.21.5", "^0.20.4"])("flags %s against the exact 0.21.5 pin", (range) => {
    const r = runChecker(fixture({ compliance: range }));
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: package\.json pins @yawlabs\/mcp-compliance/);
  });

  it("does not require the devDependency at all", () => {
    const r = runChecker(fixture({ readme: "Tested with Yaw MCP 1.2.13 or newer.\n" }));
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

  it("flags a package.json that is not valid JSON", () => {
    const root = fixture({ readme: "Tested with Yaw MCP 1.2.13 or newer.\n" });
    writeFileSync(join(root, "package.json"), "{not json");
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: could not read package\.json/);
  });

  it("flags a missing package.json instead of silently passing", () => {
    const root = fixture({ readme: "Tested with Yaw MCP 1.2.13 or newer.\n" });
    rmSync(join(root, "package.json"));
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: could not read package\.json/);
  });

  // CLAIM_RE accepts an optional "v" before the version and "or later" beside
  // "or newer"; both spellings must still be compared against YAW_MCP_MIN.
  it("flags a stale claim written with a 'v' prefix and 'or later'", () => {
    const root = fixture({ compliance: "0.21.5", readme: "Tested with Yaw MCP v0.0.1 or later.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/says 0\.0\.1/);
  });

  it("passes the current floor written with a 'v' prefix and 'or newer'", () => {
    const root = fixture({ compliance: "0.21.5", readme: "Tested with Yaw MCP v1.2.13 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(0);
  });

  it("reports both drift kinds when the range and a claim are both stale", () => {
    const root = fixture({ compliance: "^0.19.0", readme: "Tested with Yaw MCP 0.0.1 or newer.\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT: package\.json pins/);
    expect(r.out).toMatch(/DRIFT: 1 Yaw MCP floor claim/);
  });
});

/**
 * Online runs: fetch is replaced by a --import data-URL module registered before
 * the checker loads, so the staleness branch never touches registry.npmjs.org.
 */
function runOnlineChecker(root: string, fetchBody: string): { code: number | null; out: string } {
  const preload = "data:text/javascript," + encodeURIComponent(fetchBody);
  const r = spawnSync(process.execPath, ["--import", preload, CHECKER, "--root", root], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

/** The registry document, as a parenthesized JS expression (an arrow body of `{` reads as a block). */
const latestJson = (version: string, compliance: string): string =>
  `(${JSON.stringify({ version, dependencies: { "@yawlabs/mcp-compliance": compliance } })})`;

describe("check-yaw-mcp-floor staleness check (online, stubbed fetch)", () => {
  const cleanFixture = () => fixture({ compliance: "0.21.5", readme: "Tested with Yaw MCP 1.2.13 or newer.\n" });

  it("warns, without failing, when a newer @yawlabs/mcp has shipped", () => {
    const r = runOnlineChecker(
      cleanFixture(),
      `globalThis.fetch = async () => ({ ok: true, json: async () => ${latestJson("99.0.0", "0.21.5")} });`,
    );
    expect(r.code, r.out).toBe(0);
    expect(r.out).toMatch(/WARNING: @yawlabs\/mcp 99\.0\.0 is the latest/);
  });

  it("warns when the latest release moved the mcp-compliance range on the same version", () => {
    const r = runOnlineChecker(
      cleanFixture(),
      `globalThis.fetch = async () => ({ ok: true, json: async () => ${latestJson("1.2.13", "9.9.9")} });`,
    );
    expect(r.code, r.out).toBe(0);
    expect(r.out).toMatch(/WARNING: @yawlabs\/mcp 1\.2\.13 is the latest \(mcp-compliance 9\.9\.9\)/);
  });

  it("reports the floor is current when the latest release matches it", () => {
    const r = runOnlineChecker(
      cleanFixture(),
      `globalThis.fetch = async () => ({ ok: true, json: async () => ${latestJson("1.2.13", "0.21.5")} });`,
    );
    expect(r.code, r.out).toBe(0);
    expect(r.out).toMatch(/current: matches the latest @yawlabs\/mcp release/);
  });

  it("exits 0 and says so on stderr when the network is unavailable", () => {
    const r = runOnlineChecker(
      cleanFixture(),
      `globalThis.fetch = async () => { throw new Error("simulated network down"); };`,
    );
    expect(r.code, r.out).toBe(0);
    expect(r.out).toMatch(/staleness not checked: simulated network down/);
  });
});

describe("check-yaw-mcp-floor runs from a linked checkout", () => {
  // Node realpaths the main module's URL but not argv[1]; isMainModule realpaths
  // both, so a junctioned or symlinked scripts/ still runs main() and sees drift.
  it("still reports drift when invoked through a junction / symlink to scripts/", () => {
    const driftRoot = fixture({ readme: "Tested with Yaw MCP 0.0.1 or newer.\n" });
    const linkParent = mkdtempSync(join(tmpdir(), "ssh-mcp-yaw-floor-link-"));
    dirs.push(linkParent);
    const linked = join(linkParent, "scripts");
    // "junction" needs no privilege on Windows; the type is ignored elsewhere.
    symlinkSync(join(repoRoot, "scripts"), linked, "junction");
    const r = spawnSync(process.execPath, [join(linked, "check-yaw-mcp-floor.mjs"), "--offline", "--root", driftRoot], {
      encoding: "utf8",
      timeout: 60_000,
    });
    const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
    expect(r.status, out).toBe(1);
    expect(out).toMatch(/says 0\.0\.1/);
    expect(out).toMatch(/DRIFT/);
  });
});
