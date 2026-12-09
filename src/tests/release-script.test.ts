import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isolatedGitEnv } from "./release-git-env.js";

// release.sh cannot run in a test (it pushes, tags and publishes), so the parts
// pinned here are lifted out of the file as they ship and run in bash on their
// own, the way f5-release-guards.test.ts does for the tag and tree guards.
const REPO_ROOT = resolve(__dirname, "../..");
const SCRIPT = readFileSync(resolve(REPO_ROOT, "release.sh"), "utf8");
const GIT_ENV = isolatedGitEnv();
const hasBash = spawnSync("bash", ["-c", "exit 0"]).status === 0;
const hasJq = hasBash && spawnSync("bash", ["-c", "command -v jq"]).status === 0;
const TIMEOUT = 60_000;

function extractFn(name: string): string {
  const oneLine = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{.*\\}$`, "m"));
  if (oneLine) return oneLine[0];
  const block = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "m"));
  if (!block) throw new Error(`release.sh has no ${name}() helper`);
  return block[0];
}

const COLOURS = SCRIPT.match(/^RED=[\s\S]*?^NC=.*$/m)?.[0] ?? "";

function runBash(body: string, cwd?: string, header = "set -euo pipefail"): { status: number | null; out: string } {
  const prelude = [COLOURS, ...["info", "warn", "fail"].map(extractFn)].join("\n");
  const r = spawnSync("bash", ["-s"], { cwd, env: GIT_ENV, input: `${header}\n${prelude}\n${body}`, encoding: "utf8" });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

// --- the failure banner -----------------------------------------------------
// The banner used to be an ERR trap alone. Functions do not inherit an ERR
// trap without errtrace, so a failure inside one (a hook refusing the step-3
// commit, a rejected step-4 push) ended the run with only the tool's own
// message. set -E is not the fix: bash clears -e inside $(...), so with an
// inherited trap a tolerated failure inside a command substitution printed a
// false "Release failed" banner INTO the captured value and the run went on.
describe.skipIf(!hasBash)("release.sh failure banner", { timeout: TIMEOUT }, () => {
  // From `set -...` through the fail() helper: the options, the traps and the
  // helpers, exactly as the script starts.
  const header = SCRIPT.match(/^set -[\s\S]*?^fail\(\) \{.*\}$/m)?.[0] ?? "";
  const run = (body: string) => runBash(body, undefined, header);
  const banners = (out: string) => (out.match(/Release (failed|aborted)/g) ?? []).length;

  it("prints one banner for a failure inside a function", () => {
    const r = run("g() { false; }\necho before\ng\necho after");
    expect(r.status).toBe(1);
    expect(r.out).toContain("before");
    expect(r.out).not.toContain("after");
    expect(banners(r.out)).toBe(1);
  });

  it("prints one banner, with the line, for a failure at the top level", () => {
    const r = run("true\nfalse\necho after");
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/Release failed at line \d+ \(exit code 1\)/);
    expect(banners(r.out)).toBe(1);
  });

  it("prints no banner after fail(), which already said what went wrong", () => {
    const r = run('fail "boom"');
    expect(r.status).toBe(1);
    expect(r.out).toContain("boom");
    expect(banners(r.out)).toBe(0);
  });

  it("prints a banner when fail() runs inside a command substitution, whose message is swallowed", () => {
    const r = run('f() { fail "inner"; }\nv=$(f)\necho after');
    expect(r.status).toBe(1);
    expect(r.out).not.toContain("after");
    expect(banners(r.out)).toBe(1);
  });

  it("keeps a tolerated failure inside a command substitution out of the captured value", () => {
    const r = run('f() { grep -q zz /dev/null; echo after; }\nx=$(f)\necho "x=[$x]"');
    expect(r.status).toBe(0);
    expect(r.out).toContain("x=[after]");
    expect(banners(r.out)).toBe(0);
  });

  it("prints nothing on a clean exit", () => {
    const r = run("echo done\nexit 0");
    expect(r.status).toBe(0);
    expect(banners(r.out)).toBe(0);
  });
});

// --- CHANGELOG promotion ----------------------------------------------------
describe.skipIf(!hasBash)("release.sh promote_changelog", { timeout: TIMEOUT }, () => {
  const FNS = [
    "changelog_section",
    "changelog_nonempty",
    "changelog_dash",
    "changelog_prev_tag",
    "changelog_generated_body",
    "changelog_update_links",
    "promote_changelog",
  ]
    .map(extractFn)
    .join("\n");
  let root: string;
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, stdio: "pipe", env: GIT_ENV });

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "release-cl-"));
    git("init", "-q");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    git("config", "commit.gpgsign", "false");
    git("config", "tag.gpgsign", "false");
    git("commit", "-q", "--allow-empty", "-m", "first");
    git("tag", "v1.2.2");
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const promote = () => runBash(`${FNS}\nVERSION=1.2.3\npromote_changelog`, root);

  // awk -v runs escape processing on its value: `\\.\pipe\x` came out as
  // `\.pipex` and `\n` as a newline, in CHANGELOG.md and so in the GitHub
  // release notes step 6 takes from it. This repo's subjects name Windows
  // paths like \\.\pipe\openssh-ssh-agent.
  it("copies a commit subject with backslashes into the generated entry verbatim", () => {
    const subject = "fix: \\\\.\\pipe\\openssh-ssh-agent and \\n x \\t y";
    git("commit", "-q", "--allow-empty", "-m", subject);
    writeFileSync(join(root, "CHANGELOG.md"), "# Changelog\n\n## [Unreleased]\n\n## [1.2.2] -- 2026-01-01\n\n- old\n");
    const r = promote();
    expect(r.status, r.out).toBe(0);
    const cl = readFileSync(join(root, "CHANGELOG.md"), "utf8");
    expect(cl).toContain(`- ${subject}\n`);
    expect(cl).toMatch(/^## \[Unreleased\]\n\n## \[1\.2\.3\] -- \d{4}-\d{2}-\d{2}\n\n### Changed\n/m);
    expect(r.out).not.toMatch(/awk: .*warning/i);
  });

  it("still promotes a non-empty [Unreleased] under a fresh, empty one", () => {
    writeFileSync(
      join(root, "CHANGELOG.md"),
      "# Changelog\n\n## [Unreleased]\n\n### Fixed\n- a \\\\.\\pipe fix\n\n## [1.2.2] -- 2026-01-01\n\n- old\n",
    );
    const r = promote();
    expect(r.status, r.out).toBe(0);
    const cl = readFileSync(join(root, "CHANGELOG.md"), "utf8");
    expect(cl).toMatch(
      /^## \[Unreleased\]\n\n## \[1\.2\.3\] -- \d{4}-\d{2}-\d{2}\n\n### Fixed\n- a \\\\\.\\pipe fix\n/m,
    );
  });
});

// --- server.json sync (step 2) ------------------------------------------------
describe.skipIf(!hasJq)("release.sh sync_server_json", { timeout: TIMEOUT }, () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "release-sj-"));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));
  const sync = () => runBash(`${extractFn("sync_server_json")}\nVERSION=1.2.3\nsync_server_json`, root);
  const read = () => readFileSync(join(root, "server.json"), "utf8");

  // The skip used to read only the top-level .version, and the rewrite set only
  // packages[0]: a stale package version passed step 2 and was refused at
  // step 4, after the commit and tag had been made.
  it("rewrites when only a package version is stale, and sets every package", () => {
    writeFileSync(
      join(root, "server.json"),
      `${JSON.stringify({ name: "x", version: "1.2.3", packages: [{ version: "1.2.3" }, { version: "1.2.2" }] }, null, 2)}\n`,
    );
    const r = sync();
    expect(r.status, r.out).toBe(0);
    const s = JSON.parse(read()) as { version: string; packages: { version: string }[] };
    expect(s.version).toBe("1.2.3");
    expect(s.packages.map((p) => p.version)).toEqual(["1.2.3", "1.2.3"]);
  });

  // Native Windows jq writes CRLF; the bump left a CRLF server.json in the tree
  // and git warned on every release commit.
  it("writes LF line endings", () => {
    writeFileSync(
      join(root, "server.json"),
      `${JSON.stringify({ version: "1.2.2", packages: [{ version: "1.2.2" }] })}\n`,
    );
    expect(sync().status).toBe(0);
    const text = read();
    expect(text).not.toContain("\r");
    expect(JSON.parse(text)).toEqual({ version: "1.2.3", packages: [{ version: "1.2.3" }] });
  });

  it("leaves an in-sync server.json byte-for-byte alone", () => {
    const original = '{\n    "version": "1.2.3",\n    "packages": [ { "version": "1.2.3" } ]\n}\n';
    writeFileSync(join(root, "server.json"), original);
    expect(sync().status).toBe(0);
    expect(read()).toBe(original);
  });
});

// --- the packed file list (step 5) ---------------------------------------------
describe.skipIf(!hasBash)("release.sh assert_packed_files", { timeout: TIMEOUT }, () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "release-pack-"));
    writeFileSync(join(root, "package.json"), readFileSync(resolve(REPO_ROOT, "package.json")));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  // `npm` is a bash function here, so the listing is whatever the case says.
  const check = (paths: string[] | null) => {
    const fake =
      paths === null
        ? "npm() { echo 'npm error pack failed' >&2; return 1; }"
        : `npm() { printf '%s' '${JSON.stringify([{ files: paths.map((path) => ({ path })) }])}'; }`;
    return runBash(`${extractFn("assert_packed_files")}\n${fake}\nassert_packed_files`, root);
  };
  const FULL = [
    "bin/ssh-mcp.mjs",
    "dist/index.js",
    "dist/server.js",
    "dist/server.d.ts",
    "dist/chunk-abc.js",
    "package.json",
  ];

  it("passes when every bin, exports and CLI entry is packed", () => {
    const r = check(FULL);
    expect(r.status, r.out).toBe(0);
  });

  it.each(["dist/server.js", "dist/server.d.ts", "dist/index.js", "bin/ssh-mcp.mjs"])(
    "refuses a tarball without %s",
    (missing) => {
      const r = check(FULL.filter((p) => p !== missing));
      expect(r.status).toBe(1);
      expect(r.out).toContain(missing);
    },
  );

  it("refuses when npm pack itself fails", () => {
    const r = check(null);
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/npm pack/);
  });
});

// --- script text that has no executable seam ----------------------------------
describe("release.sh publish steps", () => {
  const code = SCRIPT.split("\n")
    .filter((l) => !/^\s*#/.test(l))
    .join("\n");

  // prepublishOnly rebuilt dist/ inside `npm publish`, so the tarball was a
  // second, unchecked build, not the one step 1 linted, tested and graded.
  it("publishes the step-1 build: file list checked, lifecycle scripts skipped", () => {
    const step5 = code.slice(code.indexOf('step 5 "'), code.indexOf('step 6 "'));
    expect(step5).toMatch(/npm publish --access public --ignore-scripts 2>&1/);
    expect(step5.indexOf("assert_packed_files")).toBeGreaterThan(-1);
    expect(step5.indexOf("assert_packed_files")).toBeLessThan(step5.indexOf("npm publish --access"));
  });

  // Without --verify-tag, gh mints a missing tag at the default branch's tip.
  it("creates the GitHub release only from a tag that already exists", () => {
    expect(code).toMatch(/gh release create "v\$\{VERSION\}" \\\n\s*--verify-tag/);
  });

  it("names every public step in the confirmation prompt", () => {
    const prompt = code.slice(code.indexOf("About to release"), code.indexOf("Continue? (y/N)"));
    for (const s of [
      "package.json",
      "server.json",
      "CHANGELOG.md",
      "npm",
      "GitHub release",
      "MCP Registry",
      "Verify",
    ]) {
      expect(prompt).toContain(s);
    }
  });
});
