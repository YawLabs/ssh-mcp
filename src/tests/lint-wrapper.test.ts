import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// scripts/lint.mjs runs biome; a .cmd/.bat target (the `.bin/biome.cmd` shim, or
// YAWLABS_BIOME_BIN pointing at a batch file) needs cmd.exe. It was spawned with
// `shell: true`, which joins the command and its arguments UNQUOTED, so a path
// with a space reached cmd.exe as two words ("C:\Users\John" + "Doe\...").
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const LINT = join(repoRoot, "scripts", "lint.mjs");
const isWin = process.platform === "win32";

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe.runIf(isWin)("lint.mjs: a batch-file biome under a path with spaces", () => {
  it("runs the batch file and hands it every argument intact", () => {
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp lint "));
    dirs.push(dir);
    const bat = join(dir, "fake biome.cmd");
    // Echo each argument on its own line, then exit 7, so the test sees both
    // the arguments and that biome's own status is passed through.
    writeFileSync(
      bat,
      '@echo off\r\n:loop\r\nif "%~1"=="" goto done\r\necho ARG[%~1]\r\nshift\r\ngoto loop\r\n:done\r\nexit /b 7\r\n',
    );
    const argDir = join(dir, "src dir");
    // "a!OS!b": cmd.exe expands !OS! when delayed expansion is on (the registry's
    // DelayedExpansion value, which /d does not override); lint.mjs passes /v:off.
    const r = spawnSync(process.execPath, [LINT, "check", argDir, "a!OS!b", "--write"], {
      env: { ...process.env, YAWLABS_BIOME_BIN: bat },
      encoding: "utf8",
      timeout: 60_000,
    });
    const out = `${r.stdout}${r.stderr}`;
    expect(out).toContain("ARG[check]");
    expect(out).toContain(`ARG[${argDir}]`);
    expect(out).toContain("ARG[a!OS!b]");
    expect(out).toContain("ARG[--write]");
    expect(r.status, out).toBe(7);
  });

  it("refuses an argument cmd.exe would rewrite, rather than passing it altered", () => {
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp lint "));
    dirs.push(dir);
    const bat = join(dir, "biome.cmd");
    writeFileSync(bat, "@echo off\r\necho RAN\r\n");
    const r = spawnSync(process.execPath, [LINT, "check", "a%PATH%b"], {
      env: { ...process.env, YAWLABS_BIOME_BIN: bat },
      encoding: "utf8",
      timeout: 60_000,
    });
    const out = `${r.stdout}${r.stderr}`;
    expect(out).not.toContain("RAN");
    expect(out).toMatch(/cannot pass .* through cmd\.exe/);
    expect(r.status).toBe(1);
  });
});
