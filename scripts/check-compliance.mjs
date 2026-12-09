#!/usr/bin/env node
/**
 * Release gate: grade the built server with @yawlabs/mcp-compliance and refuse
 * anything below grade A.
 *
 * Why A: Yaw MCP grades every server it fronts with the same tool, and a grade
 * below its YAW_MCP_MIN_COMPLIANCE blocks every way of starting that server. A
 * regression that drops the grade would otherwise ship unnoticed -- this repo has
 * no CI that runs it (see scripts/lint.mjs).
 *
 * The grader is a pinned devDependency, not `npx @latest`, so the version that
 * grades a release here is the version line Yaw MCP grades with. Keep the two in
 * step: package.json's "@yawlabs/mcp-compliance" follows the range in Yaw MCP's own
 * package.json.
 *
 * Nothing passes silently:
 *   - grade below A, or the grader cannot run           -> exit 1
 *   - tests the grader SKIPPED, and grader warnings     -> printed as warnings,
 *     because a skip is a check that did not happen, not a check that passed
 *   - the grader is not installed (`npm ci` not run)    -> exit 1 with the fix;
 *     a gate that quietly no-ops on a broken install is how a bad grade ships
 *
 * What is graded (complianceTargets): `node dist/index.js`, the published
 * launcher `node bin/ssh-mcp.mjs` under its default runtime (which spawns oam
 * when a usable one exists), and -- when an oam at the floor is available -- the
 * launcher under SSH_MCP_RUNTIME=oam; that last pass is printed as skipped
 * otherwise. Every target must grade A.
 *
 * The run itself needs no network: the server is spawned from dist/ over stdio.
 *
 * Usage: node scripts/check-compliance.mjs   (after `npm run build`)
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isMainModule } from "./is-main-module.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MIN_GRADE = "A";
const GRADES = ["A", "B", "C", "D", "F"];

/**
 * The verdict for one JSON report: `{ ok, lines, warnings }`. Pure, so the
 * pass/warn/fail rules are testable without spawning a server.
 */
export function evaluateReport(report, minGrade = MIN_GRADE) {
  const lines = [];
  const warnings = [];
  const grade = typeof report?.grade === "string" ? report.grade.toUpperCase() : null;
  if (!grade || !GRADES.includes(grade)) {
    return { ok: false, lines: [`no grade in the report (${JSON.stringify(report?.grade)})`], warnings };
  }
  const summary = report.summary ?? {};
  lines.push(
    `grade ${grade} (score ${report.score ?? "?"}), spec ${report.specVersion ?? "?"}, ` +
      `${summary.passed ?? "?"}/${summary.total ?? "?"} passed, ${summary.failed ?? "?"} failed, ${summary.skipped ?? 0} skipped`,
  );
  const tests = Array.isArray(report.tests) ? report.tests : [];
  for (const t of tests) {
    if (t.skipped === true || t.status === "skip" || t.status === "skipped") {
      warnings.push(`skipped: ${t.id}${t.details ? ` -- ${t.details}` : ""}`);
    }
  }
  if ((summary.skipped ?? 0) > 0 && warnings.length === 0) {
    warnings.push(`${summary.skipped} test(s) skipped (the report does not say which)`);
  }
  for (const t of tests) {
    if (t.passed === false && !(t.skipped === true)) {
      lines.push(`failed: ${t.id}${t.required ? " (required)" : ""}${t.details ? ` -- ${t.details}` : ""}`);
    }
  }
  for (const w of Array.isArray(report.warnings) ? report.warnings : []) {
    warnings.push(`grader warning: ${typeof w === "string" ? w : JSON.stringify(w)}`);
  }
  const ok = GRADES.indexOf(grade) <= GRADES.indexOf(minGrade.toUpperCase());
  return { ok, lines, warnings };
}

/**
 * What is graded: `{ label, argv, env }` per run, env being overrides on top of
 * process.env (undefined deletes).
 *
 * dist/index.js on this Node is the server itself. bin/ssh-mcp.mjs is what users
 * actually run (`npx @yawlabs/ssh-mcp`, the package `bin`), and under the default
 * `auto` it spawns oam whenever a usable one exists -- so its stdio handling, its
 * argv forwarding and the oam runtime are graded too, with SSH_MCP_RUNTIME
 * cleared so the release shell's own setting cannot pick the runtime. When an
 * oam at the floor is available (`oamAtFloor`), a third pass demands it with
 * SSH_MCP_RUNTIME=oam, so the oam path is graded even on a machine where `auto`
 * would have chosen the same runtime anyway; without one that pass is reported
 * as skipped.
 */
export function complianceTargets(root, { oamAtFloor }) {
  const launcher = join(root, "bin", "ssh-mcp.mjs");
  const targets = [
    { label: "dist/index.js on Node", argv: [process.execPath, join(root, "dist", "index.js")], env: {} },
    {
      label: "bin/ssh-mcp.mjs, default runtime",
      argv: [process.execPath, launcher],
      env: { SSH_MCP_RUNTIME: undefined },
    },
  ];
  if (oamAtFloor) {
    targets.push({
      label: "bin/ssh-mcp.mjs, SSH_MCP_RUNTIME=oam",
      argv: [process.execPath, launcher],
      env: { SSH_MCP_RUNTIME: "oam" },
    });
  }
  return targets;
}

/**
 * Why one grader run fails the gate, or null when it passes. A grade-A report
 * whose grader still exited non-zero -- killed at the timeout after printing its
 * JSON, or crashing in teardown -- is NOT "below grade A"; saying so sent people
 * after compliance failures that did not exist.
 */
export function failureMessage({ ok, status, signal = null, error = null }) {
  // A grader killed by a signal has no exit status (status is null), so it is
  // reported as the kill, never as "exited null".
  const ended = status === null && signal ? `killed by ${signal}` : `exit ${status}`;
  if (!ok) return `below grade ${MIN_GRADE} (${ended}). Fix the failures above before releasing.`;
  if (status === 0) return null;
  const how = status === null && signal ? `was killed by ${signal}` : `exited ${status}`;
  const why = [
    status !== null && signal ? `signal ${signal}` : null,
    error ? `${error?.code ?? ""} ${error?.message ?? String(error)}`.trim() : null,
  ].filter(Boolean);
  return (
    `the report says grade ${MIN_GRADE} or better, but the grader ${how}` +
    `${why.length > 0 ? ` (${why.join("; ")})` : ""}. Treating the run as failed; rerun it.`
  );
}

/** Whether the launcher can serve on an oam at the floor: `SSH_MCP_RUNTIME=oam ... --version` exits 0. */
function oamAtFloorAvailable(root) {
  const env = { ...process.env, SSH_MCP_RUNTIME: "oam" };
  const r = spawnSync(process.execPath, [join(root, "bin", "ssh-mcp.mjs"), "--version"], {
    env,
    encoding: "utf8",
    timeout: 60_000,
    windowsHide: true,
  });
  return r.status === 0;
}

/** Grade one target. Returns true when it passes. */
function grade(cli, target) {
  const env = { ...process.env };
  for (const [k, v] of Object.entries(target.env)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  console.log(`mcp-compliance: grading ${target.label}`);
  const r = spawnSync(
    process.execPath,
    [cli, "test", "--format", "json", "--min-grade", MIN_GRADE, "--", ...target.argv],
    { cwd: REPO_ROOT, env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 300_000 },
  );
  let report;
  try {
    report = JSON.parse(r.stdout);
  } catch {
    console.error(`mcp-compliance did not produce a JSON report for ${target.label} (exit ${r.status}).`);
    if (r.error) console.error(String(r.error));
    if (r.stderr) console.error(r.stderr.trim());
    return false;
  }
  const { ok, lines, warnings } = evaluateReport(report);
  for (const l of lines) console.log(`  ${l}`);
  for (const w of warnings) console.warn(`  WARNING ${w}`);
  // --min-grade makes the grader exit 1 below the threshold; trust whichever
  // of the two is stricter.
  const failure = failureMessage({ ok, status: r.status, signal: r.signal, error: r.error });
  if (failure) {
    console.error(`mcp-compliance (${target.label}): ${failure}`);
    return false;
  }
  console.log(`mcp-compliance (${target.label}): grade ${report.grade}, at or above ${MIN_GRADE}.`);
  return true;
}

function main() {
  const pkg = join(REPO_ROOT, "node_modules", "@yawlabs", "mcp-compliance", "package.json");
  if (!existsSync(pkg)) {
    console.error("mcp-compliance is not installed (node_modules/@yawlabs/mcp-compliance is missing).");
    console.error("Run `npm ci` -- it is a pinned devDependency. Refusing to skip the compliance gate.");
    process.exit(1);
  }
  const entry = join(REPO_ROOT, "dist", "index.js");
  if (!existsSync(entry)) {
    console.error("dist/index.js is missing -- run `npm run build` first.");
    process.exit(1);
  }
  const { bin: binField } = JSON.parse(readFileSync(pkg, "utf8"));
  const rel = typeof binField === "string" ? binField : Object.values(binField ?? {})[0];
  const cli = join(dirname(pkg), String(rel));

  const oamAtFloor = oamAtFloorAvailable(REPO_ROOT);
  let failed = false;
  // Every target is graded even after a failure, so one run reports them all.
  for (const target of complianceTargets(REPO_ROOT, { oamAtFloor })) {
    if (!grade(cli, target)) failed = true;
  }
  if (!oamAtFloor) {
    console.warn(
      "  WARNING skipped: bin/ssh-mcp.mjs under SSH_MCP_RUNTIME=oam -- no oam at the floor on this machine " +
        "(`SSH_MCP_RUNTIME=oam node bin/ssh-mcp.mjs --version` did not exit 0)",
    );
  }
  if (failed) process.exit(1);
}

// Only run when invoked directly, so evaluateReport stays importable. Through
// a junction or symlink a plain resolve() compare skipped main() and exited 0
// having graded nothing, which release.sh read as a pass; see is-main-module.mjs.
if (isMainModule(process.argv[1], import.meta.url)) {
  main();
}
