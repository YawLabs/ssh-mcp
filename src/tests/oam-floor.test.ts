import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// Ported from aws-mcp's src/oam-floor.test.ts. The subject lives in scripts/, which
// tsconfig does not include, so it is exercised as a child process -- offline, since
// these cases are about drift and a unit test must not depend on GitHub.
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CHECKER = join(repoRoot, "scripts", "check-oam-floor.mjs");

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

/** A synthetic repo carrying only the files the checker reads. */
function fixture(files: {
  launcher?: string;
  readme?: string;
  launcherTest?: string;
  claudeMd?: string;
  changelog?: string;
}): string {
  const root = mkdtempSync(join(tmpdir(), "ssh-mcp-floor-"));
  dirs.push(root);
  mkdirSync(join(root, "bin"), { recursive: true });
  mkdirSync(join(root, "src", "tests"), { recursive: true });
  writeFileSync(join(root, "bin", "ssh-mcp.mjs"), files.launcher ?? "const OAM_MIN = [0, 18, 0];\n");
  if (files.readme !== undefined) writeFileSync(join(root, "README.md"), files.readme);
  if (files.claudeMd !== undefined) writeFileSync(join(root, "CLAUDE.md"), files.claudeMd);
  if (files.changelog !== undefined) writeFileSync(join(root, "CHANGELOG.md"), files.changelog);
  writeFileSync(
    join(root, "src", "tests", "launcher.test.ts"),
    files.launcherTest ?? "    expect(floor).toEqual([0, 18, 0]);\n",
  );
  return root;
}

function runChecker(root: string): { code: number | null; out: string } {
  const r = spawnSync(process.execPath, [CHECKER, "--offline", "--root", root], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

describe("the oam floor is consistent across this repo", () => {
  // The no-network half of the staleness check, run on every `npm test`, which is what
  // makes it gate a release: release.sh runs the suite.
  it("the real repo agrees with itself", () => {
    const r = runChecker(repoRoot);
    expect(r.code, `check-oam-floor reported drift in this repo:\n${r.out}`).toBe(0);
    expect(r.out).toMatch(/no drift/);
  });
});

describe("check-oam-floor catches drift", () => {
  // A checker with no test that it FAILS is worse than none.
  it("flags a README still claiming the previous floor", () => {
    const root = fixture({
      readme:
        "This server runs on oam.\n\nThe launcher never serves on an oam older than **0.17.1**, and picks the newest.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/DRIFT/);
    expect(r.out, "the message must name the file and line").toMatch(/README\.md:3/);
    expect(r.out, "and the version it found").toMatch(/0\.17\.1/);
  });

  it("flags a launcher test still pinning the previous floor", () => {
    const root = fixture({ launcherTest: "    expect(floor).toEqual([0, 17, 1]);\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/pins the floor at 0\.17\.1, but OAM_MIN is 0\.18\.0/);
  });

  it("flags the floor pin being gone", () => {
    const root = fixture({ launcherTest: "    // the floor assertion was deleted\n" });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/no longer pins the floor/);
  });

  it("does NOT flag a line naming a host version beside the floor", () => {
    const root = fixture({
      launcherTest:
        "    expect(floor).toEqual([0, 18, 0]);\n" +
        "      /this process is oam 0\\.9\\.0, older than 0\\.18\\.0, and no newer oam was found/,\n",
    });
    expect(runChecker(root).code).toBe(0);
  });

  it("does NOT flag the synthetic 99.0.0 floor the launcher tests raise OAM_MIN to", () => {
    const root = fixture({
      launcherTest:
        "    expect(floor).toEqual([0, 18, 0]);\n" +
        "    expect(r.stderr).toMatch(/is oam \\d+\\.\\d+\\.\\d+, older than 99\\.0\\.0/);\n",
    });
    expect(runChecker(root).code).toBe(0);
  });

  it("flags a stale claim on a line that also names the current floor", () => {
    const root = fixture({
      readme:
        "| `SSH_MCP_RUNTIME` | on oam if that is 0.18.0 or newer. An oam host older than 0.17.1 never serves. |\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
  });

  it("does NOT flag a non-oam version, such as OpenSSH's", () => {
    const root = fixture({ readme: "Probed on OpenSSH 10.2.0 or newer; older than 9.8.0 is untested.\n" });
    expect(runChecker(root).code).toBe(0);
  });

  it("does NOT flag a line that is explicitly about the past", () => {
    const root = fixture({ readme: "Numbers were taken with oam 0.8.2, long before the current 0.18.0 floor.\n" });
    expect(runChecker(root).code).toBe(0);
  });

  // README paragraphs are one physical line each, so a history clause used to
  // exempt the WHOLE paragraph -- including the current floor claim in it. A
  // README saying "serves only on oam 0.22.0 or newer" beside "used to be broken
  // on oam 0.20.2" passed while OAM_MIN was 0.23.1.
  it("flags a stale floor claim in a sentence next to a historical one on the same line", () => {
    const root = fixture({
      readme:
        "On oam the launcher serves only on oam 0.17.1 or newer. Ed25519 keys used to be broken on oam 0.9.0, and that is fixed.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
    expect(r.out, "the historical sentence is still exempt").not.toMatch(/says 0\.9\.0/);
  });

  it("ends a clause at a spaced dash, so a history clause after ' -- ' does not exempt the claim before it", () => {
    const root = fixture({
      readme:
        "- In `auto` mode an oam 0.17.1 or newer serves the server itself -- the gap that used to earn a note is closed.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
  });

  it("still exempts the historical sentence itself when the floor claim beside it is current", () => {
    const root = fixture({
      readme:
        "The launcher serves only on oam 0.18.0 or newer; the floor used to be oam 0.9.0. Numbers were taken with oam 0.8.2, long before the floor.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(0);
  });

  // The clause split above is for HISTORICAL only. Whether a sentence is a floor
  // claim about oam is decided over the whole sentence: each of these real shapes
  // puts the floor word, "oam" and the version in different clauses, and a
  // per-clause decision let all three go stale unflagged.
  it("flags a stale version whose floor word sits across a spaced dash (the launcher's MINIMUM OAM VERSION line)", () => {
    const root = fixture({
      launcher:
        "const OAM_MIN = [0, 18, 0];\n * The latest oam release, 0.17.1 -- bump OAM_MIN when oam ships a newer one.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/bin\/ssh-mcp\.mjs:2 +says 0\.17\.1/);
  });

  it("flags a stale version whose 'oam' sits across a ';' (README's discovery paragraph)", () => {
    const root = fixture({
      readme:
        "Discovery looks in `~/.oam/bin`, then every directory on `PATH`; asks every binary it finds for its version; and uses the newest one at 0.17.1 or newer.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
  });

  it("flags a stale version set off by em-dashes (README's SSH_MCP_RUNTIME=oam paragraph)", () => {
    const root = fixture({
      readme:
        "With `SSH_MCP_RUNTIME=oam` an unusable oam is an error: the launcher names each one it passed over and why — older than 0.17.1, not runnable, or a shim — and exits with status 1.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
  });

  // README's Runtime selection lead ("The minimum is the latest oam release,
  // currently X.Y.Z") and its Requirements bullet ("oam X.Y.Z+") state the floor
  // in words the claim pattern did not know, so neither was ever checked.
  it("flags a stale floor stated as 'the minimum' or as 'X.Y.Z+'", () => {
    const root = fixture({
      readme:
        "The default runtime prefers [oam](https://oamjs.org). The minimum is the **latest oam release, currently 0.17.1**, and the launcher never serves on an older oam.\n- Optional: [oam](https://oamjs.org) 0.17.2+ (preferred by `auto`)\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/README\.md:1 +says 0\.17\.1/);
    expect(r.out).toMatch(/README\.md:2 +says 0\.17\.2/);
  });

  it("flags CLAUDE.md quoting a stale floor", () => {
    const root = fixture({
      claudeMd:
        "- `bin/ssh-mcp.mjs` -- Re-measured on 0.18.0 against a local server. `SSH_MCP_RUNTIME=oam` is the hard requirement: the newest `oam` binary at or above `OAM_MIN` (the latest oam release, 0.17.1), or exit 1.\n",
    });
    const r = runChecker(root);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/CLAUDE\.md:1 +says 0\.17\.1/);
  });

  it("checks only CHANGELOG's [Unreleased] section, and sets aside a '(was X.Y.Z)' previous floor", () => {
    const ok = fixture({
      changelog:
        "# Changelog\n\n## [Unreleased]\n\n- **The oam floor is now 0.18.0** (was 0.17.1).\n\n## [1.0.0]\n\n- **The oam floor is now 0.17.1** (the latest oam release).\n",
    });
    expect(runChecker(ok).code, runChecker(ok).out).toBe(0);
    const stale = fixture({
      changelog: "# Changelog\n\n## [Unreleased]\n\n- **The oam floor is now 0.17.1.**\n\n## [1.0.0]\n",
    });
    const r = runChecker(stale);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toMatch(/CHANGELOG\.md:5 +says 0\.17\.1/);
  });

  it("fails loudly when OAM_MIN cannot be found at all", () => {
    const root = fixture({ launcher: "// somebody renamed the constant\n" });
    const r = runChecker(root);
    expect(r.code, r.out).not.toBe(0);
    expect(r.out).toMatch(/OAM_MIN/);
  });
});

describe("every floor occurrence in this repo's prose is checked", () => {
  // The rule tests above use synthetic lines. This one runs on the REAL files: each
  // occurrence of the current floor in README.md, CLAUDE.md and the launcher is set
  // stale ON ITS OWN in a scratch copy, and the checker must then report that line.
  // A sentence split once left three real claims unchecked while every synthetic test
  // passed (bin's "The latest oam release, X -- bump OAM_MIN", README's "; and uses
  // the newest one at X or newer", README's "older than X" between em-dashes).
  //
  // The one kind of occurrence allowed to go unflagged is a measurement record --
  // "verified on X", "(re-)measured [end to end] on X" -- which stays true after a bump: it says
  // what was run, not what the floor is. Anything else that names the floor without
  // being a checked claim (an example, an illustration) must not name the floor at
  // all, or this test fails and the occurrence has to be classified.
  const MEASUREMENT_RECORD = /\b(?:verified|measured)(?: end to end)? on (?:oam )?$/i;
  const SCANNED_PROSE = ["README.md", "CLAUDE.md", "bin/ssh-mcp.mjs"];

  it("reports each occurrence when it alone is made stale", async () => {
    const checker = (await import(pathToFileURL(CHECKER).href)) as {
      readFloor(root: string): number[];
      findDrift(root: string, floor: number[]): { file: string; line: number; found: string }[];
    };
    const floor = checker.readFloor(repoRoot);
    const want = floor.join(".");
    const stale = [floor[0], floor[1], floor[2] + 1000].join(".");
    const all = ["bin/ssh-mcp.mjs", "README.md", "src/tests/launcher.test.ts", "CLAUDE.md", "CHANGELOG.md"];
    const original = new Map<string, string>();
    for (const rel of all) {
      try {
        original.set(rel, readFileSync(join(repoRoot, rel), "utf8"));
      } catch {
        // a missing file is the checker's business, not this test's
      }
    }
    const root = mkdtempSync(join(tmpdir(), "ssh-mcp-floor-each-"));
    dirs.push(root);
    const write = (overrides: Record<string, string>) => {
      for (const [rel, text] of original) {
        mkdirSync(dirname(join(root, rel)), { recursive: true });
        writeFileSync(join(root, rel), overrides[rel] ?? text);
      }
    };
    write({});
    expect(checker.findDrift(root, floor), "the unmodified copy must be clean").toEqual([]);

    const unchecked: string[] = [];
    let checked = 0;
    for (const rel of SCANNED_PROSE) {
      const text = original.get(rel);
      if (text === undefined) continue;
      for (const m of text.matchAll(new RegExp(want.replaceAll(".", "\\."), "g"))) {
        const at = m.index ?? 0;
        if (rel === "bin/ssh-mcp.mjs" && /const OAM_MIN = \[[^\]]*$/.test(text.slice(at - 40, at))) continue;
        // The text before the version, with a JS comment's line breaks and `*` gutters
        // folded away, so "measured on\n * X" reads as one phrase.
        const before = text.slice(Math.max(0, at - 80), at).replace(/\s*\n\s*\*?\s*/g, " ");
        if (MEASUREMENT_RECORD.test(before)) continue;
        const line = text.slice(0, at).split("\n").length;
        write({ [rel]: text.slice(0, at) + stale + text.slice(at + want.length) });
        const hit = checker.findDrift(root, floor).some((d) => d.file === rel && d.line === line);
        if (hit) checked++;
        else unchecked.push(`${rel}:${line}  ...${before.slice(-60)}${want}...`);
      }
    }
    write({});
    expect(unchecked, `floor occurrences the checker does not see when stale:\n${unchecked.join("\n")}`).toEqual([]);
    // Guard against the test passing vacuously (a renamed file, a changed floor format).
    expect(checked).toBeGreaterThanOrEqual(10);
  });
});

describe("check-oam-floor runs from a linked checkout", () => {
  // Node realpaths the main module's URL but not argv[1]. With a plain resolve()
  // compare, running the script through a junction or symlink skipped main() and
  // exited 0 having checked nothing -- a drifted tree passed.
  it("still reports drift when invoked through a junction / symlink to scripts/", () => {
    const root = fixture({ launcherTest: "    expect(floor).toEqual([0, 17, 1]);\n" });
    const linkParent = mkdtempSync(join(tmpdir(), "ssh-mcp-floor-link-"));
    dirs.push(linkParent);
    const linked = join(linkParent, "scripts");
    // "junction" needs no privilege on Windows; the type is ignored elsewhere.
    symlinkSync(join(repoRoot, "scripts"), linked, "junction");
    const r = spawnSync(process.execPath, [join(linked, "check-oam-floor.mjs"), "--offline", "--root", root], {
      encoding: "utf8",
      timeout: 60_000,
    });
    const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
    expect(r.status, out).toBe(1);
    expect(out).toMatch(/pins the floor at 0\.17\.1/);
  });
});
