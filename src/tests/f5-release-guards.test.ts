import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isolatedGitEnv } from "./release-git-env.js";

// release.sh cannot be run in a test (it pushes, tags and publishes), so its
// guard helpers are lifted out of the file by name and run in bash on their
// own. That pins the helpers as they actually ship, not a copy of them.
const SCRIPT = readFileSync(resolve(__dirname, "../../release.sh"), "utf8");

function extractFn(name: string): string {
  // One-liners (`fail() { ...; }`) and multi-line bodies closed by a `}` in
  // column 0, the only two shapes release.sh uses.
  const oneLine = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{.*\\}$`, "m"));
  if (oneLine) return oneLine[0];
  const block = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "m"));
  if (!block) throw new Error(`release.sh has no ${name}() helper`);
  return block[0];
}

const hasBash = spawnSync("bash", ["-c", "exit 0"]).status === 0;

// Every git and bash spawn below runs with the developer's global and system git
// config shut out (see release-git-env.ts), so a global hook or URL rewrite
// cannot fail a case.
const GIT_ENV = isolatedGitEnv();

// Each case spawns several git processes; on a loaded Windows box their setup
// alone ran past vitest's 10 s hook default, and a case past the 30 s one.
const GIT_TIMEOUT = 60_000;

// Every helper the guards call into, so a case can run any guard as it ships.
const HELPERS = [
  "info",
  "warn",
  "fail",
  "version_gt",
  "local_tag_exists",
  "origin_tag_refs",
  "ref_sha",
  "assert_tag_at_head",
  "assert_fresh_tag_absent",
  "release_tag_pushed_at_head",
  "assert_main_current",
];

function runBash(body: string, cwd?: string): { status: number | null; out: string } {
  // The colour variables the helpers print with, then the helpers themselves.
  const colours = SCRIPT.match(/^RED=[\s\S]*?^NC=.*$/m)?.[0] ?? "";
  const prelude = [colours, ...HELPERS.map(extractFn)].join("\n");
  // The script goes in on stdin, not as a `bash -c` argument: on Windows the
  // Git for Windows bash launcher cuts its command line at about 8 KB, and the
  // prelude plus preflight_repo is past that, so the function lost its closing
  // brace and every case failed with a syntax error.
  const r = spawnSync("bash", ["-s"], {
    cwd,
    env: GIT_ENV,
    input: `set -euo pipefail\n${prelude}\n${body}`,
    encoding: "utf8",
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

function initRepo(dir: string): (...args: string[]) => Buffer {
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir, stdio: "pipe", env: GIT_ENV });
  git("init", "-q");
  // release.sh insists on main; pin it rather than depend on init.defaultBranch.
  git("symbolic-ref", "HEAD", "refs/heads/main");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "commit.gpgsign", "false");
  git("config", "tag.gpgsign", "false");
  return git;
}

// A work repo under <root>/work with a temp bare repo at <root>/origin.git as
// its origin, so the ls-remote and fetch paths run with no network.
function initRepoWithOrigin(root: string): (...args: string[]) => Buffer {
  execFileSync("git", ["init", "-q", "--bare", join(root, "origin.git")], { stdio: "pipe", env: GIT_ENV });
  mkdirSync(join(root, "work"));
  const git = initRepo(join(root, "work"));
  git("remote", "add", "origin", join(root, "origin.git"));
  return git;
}

describe.skipIf(!hasBash)("release-guard test harness", { timeout: GIT_TIMEOUT }, () => {
  // A global hook, template or URL rewrite on the developer's machine must not
  // reach these repos: git and the bash helpers both see only the repo config.
  it("runs git, directly and from bash, with no global or system config", () => {
    const root = mkdtempSync(join(tmpdir(), "f5-env-"));
    try {
      const git = initRepo(root);
      const origins = (out: string) =>
        out
          .split("\n")
          .filter(Boolean)
          .map((l) => l.split("\t")[0]);
      for (const o of origins(git("config", "--show-origin", "--list").toString())) {
        expect(o).toMatch(/^file:\.git[\\/]config$/);
      }
      const r = runBash("git config --show-origin --list", root);
      expect(r.status).toBe(0);
      for (const o of origins(r.out)) expect(o).toMatch(/^file:\.git[\\/]config$/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe.skipIf(!hasBash)("release.sh version_gt", () => {
  const gt = (a: string, b: string) => runBash(`version_gt "${a}" "${b}"`);

  it.each([
    ["0.20.2", "0.20.1"],
    ["0.21.0", "0.20.9"],
    ["1.0.0", "0.99.99"],
    ["0.10.0", "0.9.0"], // numeric, not lexical
    ["0.20.1", "0.20.1-beta.1"], // a release outranks its own prerelease
    ["0.20.2", "0.20.1+build.5"], // build metadata parses, and is ignored
  ])("%s > %s", (a, b) => {
    expect(gt(a, b).status).toBe(0);
  });

  it.each([
    ["0.20.1", "0.20.1"],
    ["0.20.0", "0.20.1"],
    ["0.9.0", "0.10.0"],
    ["0.20.1-beta.1", "0.20.1"],
    ["0.20.1", "0.20.1+build.5"], // equal precedence, so not greater
  ])("%s is not > %s", (a, b) => {
    expect(gt(a, b).status).toBe(1);
  });

  it.each([
    ["0.20.2", "0.20"],
    ["0.20.2", "v0.20.1"],
    ["0.20.2", "0.20.1+"],
  ])("%s vs %s is unparseable (exit 2), not 'not greater'", (a, b) => {
    const r = gt(a, b);
    expect(r.status).toBe(2);
    expect(r.out).toContain(`unparseable version: ${b}`);
  });
});

// The pre-flight's repo checks, EXECUTED (preflight_repo, as release.sh runs
// it) against a temp repo whose origin is a temp bare repo. Nothing here may
// mutate the repo: every refusal has to land before step 1.
describe.skipIf(!hasBash)("release.sh preflight_repo", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let work: string;
  let git: (...args: string[]) => Buffer;
  const writePkg = (version: string) =>
    writeFileSync(join(work, "package.json"), `${JSON.stringify({ name: "x", version })}\n`);
  const run = (version: string) =>
    runBash(`${extractFn("preflight_repo")}\nVERSION=${version}\npreflight_repo\necho "ok $CURRENT_VERSION"`, work);

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-pre-"));
    git = initRepoWithOrigin(root);
    work = join(root, "work");
    writePkg("0.20.0");
    git("add", ".");
    git("commit", "-qm", "v0.20.0");
    git("push", "-q", "origin", "main");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("passes a fresh run on a clean, current main and leaves CURRENT_VERSION set", () => {
    const r = run("0.20.1");
    expect(r.status).toBe(0);
    expect(r.out).toContain("0.20.0 -> 0.20.1");
    expect(r.out).toContain("ok 0.20.0");
  });

  it("refuses a branch other than main", () => {
    git("checkout", "-q", "-b", "dev");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("Must be on main");
  });

  it("refuses a version not above package.json", () => {
    const r = run("0.19.9");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("not greater");
  });

  it("names an unparseable package.json version instead of calling it 'not greater'", () => {
    writePkg("0.20");
    git("commit", "-qam", "odd version");
    git("push", "-q", "origin", "main");
    const r = run("0.21.0");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("Unparseable version");
    expect(r.out).not.toContain("not greater");
  });

  it("refuses a fresh run when v0.20.1 already exists locally", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("git tag -d v0.20.1");
  });

  it("refuses a fresh run when v0.20.1 exists only on origin", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    git("tag", "-d", "v0.20.1");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("on origin");
    expect(r.out).toContain("release the next one");
  });

  it("does not take origin's v0.20.10 for v0.20.1", () => {
    git("tag", "-a", "v0.20.10", "-m", "v0.20.10");
    git("push", "-q", "origin", "v0.20.10");
    git("tag", "-d", "v0.20.10");
    expect(run("0.20.1").status).toBe(0);
  });

  it("fails closed on a fresh run when origin cannot be reached", () => {
    git("remote", "set-url", "origin", join(root, "missing.git"));
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("git ls-remote");
  });

  it("refuses a dirty tree on a fresh run", () => {
    writeFileSync(join(work, "stray.txt"), "x");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("not clean");
  });

  it("lets a resume carry dirty bump files, but nothing else", () => {
    writePkg("0.20.1");
    git("commit", "-qam", "v0.20.1");
    git("push", "-q", "origin", "main");
    writeFileSync(join(work, "package.json"), `${JSON.stringify({ name: "x", version: "0.20.1", extra: 1 })}\n`);
    const ok = run("0.20.1");
    expect(ok.status).toBe(0);
    expect(ok.out).toContain("Resuming release v0.20.1");
    writeFileSync(join(work, "stray.txt"), "x");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("not clean");
  });

  // A stale tag on a resume used to survive the pre-flight and fail only at
  // step 3 -- after lint, build, tests, the compliance gate and step 2's
  // server.json / CHANGELOG.md writes.
  it("refuses a resume whose local tag is off HEAD, in the pre-flight", () => {
    git("checkout", "-q", "-b", "side");
    git("commit", "-q", "--allow-empty", "-m", "abandoned");
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("checkout", "-q", "main");
    writePkg("0.20.1");
    git("commit", "-qam", "v0.20.1");
    git("push", "-q", "origin", "main");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("Tag v0.20.1 points at");
    expect(r.out).not.toContain("ok 0.20.1");
  });

  it("passes a resume whose local tag already names HEAD", () => {
    writePkg("0.20.1");
    git("commit", "-qam", "v0.20.1");
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "main");
    const r = run("0.20.1");
    expect(r.status).toBe(0);
    expect(r.out).toContain("ok 0.20.1");
  });

  it("refuses a main that is behind origin/main", () => {
    git("commit", "-q", "--allow-empty", "-m", "ahead");
    git("push", "-q", "origin", "main");
    git("reset", "-q", "--keep", "HEAD~1");
    const r = run("0.20.1");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("behind origin/main");
  });
});

describe.skipIf(!hasBash)("release.sh assert_release_state", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let dir: string;
  let git: (...args: string[]) => Buffer;
  const writeState = (pkg: string, server: string | null, pkg0 = server) => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "x", version: pkg }));
    if (server !== null) {
      writeFileSync(join(dir, "server.json"), JSON.stringify({ version: server, packages: [{ version: pkg0 }] }));
    }
  };
  const check = (version = "1.2.3") =>
    runBash(`${extractFn("assert_release_state")}\nVERSION=${version}\nassert_release_state "test"`, dir);
  const tagThenMoveOn = () => {
    writeState("1.2.3", "1.2.3");
    git("add", ".");
    git("commit", "-qm", "v1.2.3");
    git("tag", "-a", "v1.2.3", "-m", "v1.2.3");
    git("commit", "-q", "--allow-empty", "-m", "later");
  };

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-release-"));
    git = initRepoWithOrigin(root);
    dir = join(root, "work");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("passes when every file and the tag agree with VERSION", () => {
    writeState("1.2.3", "1.2.3");
    git("add", ".");
    git("commit", "-qm", "v1.2.3");
    git("tag", "-a", "v1.2.3", "-m", "v1.2.3");
    expect(check().status).toBe(0);
  });

  it("passes before the tag exists and without a server.json", () => {
    writeState("1.2.3", null);
    git("add", ".");
    git("commit", "-qm", "v1.2.3");
    expect(check().status).toBe(0);
  });

  it("fails when package.json drifted from VERSION", () => {
    writeState("1.2.2", "1.2.3");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("package.json");
  });

  it("fails when server.json's package version drifted", () => {
    writeState("1.2.3", "1.2.3", "1.2.2");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("server.json");
  });

  it("HEAD moved past a PUSHED tag: bring main back to the tag", () => {
    tagThenMoveOn();
    git("push", "-q", "origin", "v1.2.3");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("moved past");
    expect(r.out).toContain("git reset --keep v1.2.3");
    expect(r.out).not.toContain("git tag -d");
  });

  // Resetting main to a LOCAL tag that differs from origin's would resume a
  // release whose tag step 4 then refuses as drift.
  it("HEAD moved past a pushed tag, but the local tag names another commit than origin's: drift advice", () => {
    tagThenMoveOn();
    git("push", "-q", "origin", "v1.2.3");
    git("tag", "-f", "-a", "v1.2.3", "-m", "v1.2.3 again");
    git("commit", "-q", "--allow-empty", "-m", "even later");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("differs from origin");
    expect(r.out).toContain("git fetch origin tag v1.2.3");
    expect(r.out).not.toContain("reset --keep");
  });

  it("HEAD moved past a pushed tag, same commit but a different tag object: drift advice", () => {
    tagThenMoveOn();
    git("push", "-q", "origin", "v1.2.3");
    git("tag", "-f", "-a", "v1.2.3", "-m", "re-annotated", "HEAD~1");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("differs from origin");
    expect(r.out).not.toContain("reset --keep");
  });

  it("HEAD moved past a tag never pushed: re-tag at HEAD", () => {
    tagThenMoveOn();
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("moved past");
    expect(r.out).toContain("git tag -d v1.2.3");
    expect(r.out).not.toContain("reset --keep");
  });

  it("HEAD moved past the tag and origin is unreachable: offers both, says which is which", () => {
    tagThenMoveOn();
    git("remote", "set-url", "origin", join(root, "missing.git"));
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("moved past");
    expect(r.out).toContain("git ls-remote");
    expect(r.out).toContain("git tag -d v1.2.3");
    expect(r.out).toContain("git reset --keep v1.2.3");
  });

  // A tag off HEAD's history comes from an abandoned attempt. origin is asked
  // which recovery fits, as on the moved-past path, instead of handing the
  // user an ls-remote to run and read by hand.
  const abandonedTag = () => {
    writeState("1.2.3", "1.2.3");
    git("add", ".");
    git("commit", "-qm", "base");
    git("checkout", "-q", "-b", "side");
    git("commit", "-q", "--allow-empty", "-m", "abandoned");
    git("tag", "-a", "v1.2.3", "-m", "v1.2.3");
    git("checkout", "-q", "-");
    git("commit", "-q", "--allow-empty", "-m", "v1.2.3");
  };

  it("tag off HEAD's history, never pushed: delete it and re-run", () => {
    abandonedTag();
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("never pushed");
    expect(r.out).toContain("git tag -d v1.2.3");
    expect(r.out).not.toContain("release the next one");
    expect(r.out).not.toContain("git ls-remote --tags");
    expect(r.out).not.toContain("reset --keep");
  });

  it("tag off HEAD's history, already on origin: version taken, no delete advice", () => {
    abandonedTag();
    git("push", "-q", "origin", "v1.2.3");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("release the next one");
    expect(r.out).not.toContain("git tag -d");
    expect(r.out).not.toContain("reset --keep");
  });

  it("tag off HEAD's history and origin is unreachable: offers both, says which is which", () => {
    abandonedTag();
    git("remote", "set-url", "origin", join(root, "missing.git"));
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("could not reach origin");
    expect(r.out).toContain("git tag -d v1.2.3");
    expect(r.out).toContain("release the next one");
    expect(r.out).not.toContain("reset --keep");
  });
});

// Step 3 and the fresh-run pre-flight both ask "does v${VERSION} exist
// locally?". It must be the exact ref: the old `git tag -l | grep -q v0.20.1`
// also matched v0.20.10, so a release of 0.20.1 skipped creating its own tag.
describe.skipIf(!hasBash)("release.sh local tag checks", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let git: (...args: string[]) => Buffer;
  const run = (body: string) => runBash(`VERSION=0.20.1\nCURRENT_VERSION=0.20.0\n${body}`, join(root, "work"));

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-tag-"));
    git = initRepoWithOrigin(root);
    git("commit", "-q", "--allow-empty", "-m", "old");
    git("tag", "-a", "v0.20.10", "-m", "v0.20.10");
    git("commit", "-q", "--allow-empty", "-m", "new");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("does not take v0.20.10 for v0.20.1", () => {
    expect(run("local_tag_exists").status).not.toBe(0);
    expect(run("assert_tag_at_head").status).toBe(0);
    expect(run("assert_fresh_tag_absent").status).toBe(0);
  });

  it("refuses a fresh run when v0.20.1 already exists locally", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    expect(run("local_tag_exists").status).toBe(0);
    const r = run("assert_fresh_tag_absent");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("git tag -d v0.20.1");
    expect(r.out).toContain("0.20.0");
    // origin was asked, so only the advice that fits is printed.
    expect(r.out).toContain("never pushed");
    expect(r.out).not.toContain("release the next one");
    expect(r.out).not.toContain("git ls-remote --tags");
  });

  it("refuses a fresh run whose local tag is also on origin: version taken, no delete advice", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    const r = run("assert_fresh_tag_absent");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("release the next one");
    expect(r.out).not.toContain("git tag -d");
  });

  it("fails closed on a local tag when origin cannot be reached", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("remote", "set-url", "origin", join(root, "missing.git"));
    const r = run("assert_fresh_tag_absent");
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("git ls-remote origin failed");
    expect(r.out).not.toContain("git tag -d");
    // Offline, the tag-specific refusal cannot pick its advice, but the user
    // still has to learn the local tag is there, or fixing the connection is
    // only a re-run away from a second refusal.
    expect(r.out).toContain("v0.20.1 also exists locally");
  });
});

// Step 3, EXECUTED (commit_and_tag). The tag check must run BEFORE the bump
// commit: on a resume with dirty bump files and a stale tag, committing first
// left a new commit behind and only then refused the tag.
describe.skipIf(!hasBash)("release.sh commit_and_tag", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let work: string;
  let git: (...args: string[]) => Buffer;
  const writePkg = (version: string, extra?: number) =>
    writeFileSync(join(work, "package.json"), `${JSON.stringify({ name: "x", version, extra })}\n`);
  const run = () => runBash(`${extractFn("commit_and_tag")}\nVERSION=0.20.1\ncommit_and_tag`, work);
  const head = () => git("rev-parse", "HEAD").toString().trim();
  const dirty = () => git("status", "--porcelain").toString().trim();

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-step3-"));
    git = initRepoWithOrigin(root);
    work = join(root, "work");
    writePkg("0.20.0");
    git("add", ".");
    git("commit", "-qm", "v0.20.0");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("commits the bump and tags it (annotated) at the new HEAD", () => {
    writePkg("0.20.1");
    const r = run();
    expect(r.status).toBe(0);
    expect(dirty()).toBe("");
    expect(git("rev-parse", "v0.20.1^{commit}").toString().trim()).toBe(head());
    expect(git("cat-file", "-t", "v0.20.1").toString().trim()).toBe("tag");
  });

  it("does not take v0.20.10 for v0.20.1", () => {
    git("tag", "-a", "v0.20.10", "-m", "v0.20.10");
    writePkg("0.20.1");
    expect(run().status).toBe(0);
    expect(git("rev-parse", "v0.20.1^{commit}").toString().trim()).toBe(head());
  });

  it("skips when the tag already names HEAD and nothing is dirty", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    const before = head();
    const r = run();
    expect(r.status).toBe(0);
    expect(r.out).toContain("already exists at HEAD");
    expect(head()).toBe(before);
  });

  it("refuses a stale tag BEFORE committing the dirty bump files", () => {
    git("checkout", "-q", "-b", "side");
    git("commit", "-q", "--allow-empty", "-m", "abandoned");
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("checkout", "-q", "main");
    writePkg("0.20.1");
    const before = head();
    const r = run();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("Tag v0.20.1 points at");
    expect(head()).toBe(before);
    expect(dirty()).toContain("package.json");
  });

  it("refuses dirty bump files under a tag at HEAD instead of committing past it", () => {
    writePkg("0.20.1");
    git("commit", "-qam", "v0.20.1");
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    writePkg("0.20.1", 1);
    const before = head();
    const r = run();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("uncommitted");
    expect(head()).toBe(before);
  });
});

// Step 4's origin check, against a temp bare repo as origin so no network is
// touched. The annotated-tag case only passes if the ^{} peel line is read:
// an annotated tag's own SHA is the tag object, never HEAD.
describe.skipIf(!hasBash)("release.sh assert_origin_tag_matches", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let git: (...args: string[]) => Buffer;
  const check = () =>
    runBash(`${extractFn("assert_origin_tag_matches")}\nVERSION=0.20.1\nassert_origin_tag_matches`, join(root, "work"));

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-origin-"));
    git = initRepoWithOrigin(root);
    git("commit", "-q", "--allow-empty", "-m", "first");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("passes when origin has no such tag", () => {
    expect(check().status).toBe(0);
  });

  it("passes for an annotated tag at HEAD on origin (reads the ^{} peel)", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    expect(check().status).toBe(0);
  });

  it("passes for a lightweight tag at HEAD on origin (no peel line)", () => {
    git("tag", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    expect(check().status).toBe(0);
  });

  it("does not take origin's v0.20.10 for v0.20.1", () => {
    git("tag", "-a", "v0.20.10", "-m", "v0.20.10");
    git("push", "-q", "origin", "v0.20.10");
    git("commit", "-q", "--allow-empty", "-m", "second");
    expect(check().status).toBe(0);
  });

  it("fails when origin's tag differs from the local one", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    git("commit", "-q", "--allow-empty", "-m", "second");
    git("tag", "-f", "-a", "v0.20.1", "-m", "v0.20.1 again");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("exists on origin");
  });

  it("fails when origin's tag matches the local one but is behind HEAD", () => {
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
    git("push", "-q", "origin", "v0.20.1");
    git("commit", "-q", "--allow-empty", "-m", "second");
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("on origin points at");
  });

  it("fails closed when origin cannot be reached", () => {
    git("remote", "set-url", "origin", join(root, "missing.git"));
    const r = check();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("git ls-remote");
  });
});

// A resume AFTER the push: v0.20.1 is on origin as the same tag object as the
// local one, naming HEAD, and origin/main has since moved on past the release
// commit. The pre-flight used to require HEAD to contain origin/main, which
// made this resume impossible (pulling moves HEAD off the tag), and step 4's
// `git push origin main` would be refused as a non-fast-forward anyway. Now
// only origin/main containing HEAD is required, and step 4 pushes nothing.
// Every other resume keeps its old behaviour, and an ls-remote failure still
// fails closed. Pre-flight and step 4 both run as shipped (preflight_repo,
// push_release) against a temp repo and a temp bare origin.
describe.skipIf(!hasBash)("release.sh resume after the push", { timeout: GIT_TIMEOUT }, () => {
  let root: string;
  let work: string;
  let git: (...args: string[]) => Buffer;
  const writePkg = (version: string) =>
    writeFileSync(join(work, "package.json"), `${JSON.stringify({ name: "x", version })}\n`);
  const fns = () =>
    ["assert_origin_tag_matches", "assert_release_state", "preflight_repo", "push_release"].map(extractFn).join("\n");
  // `shim` goes after the helpers, so it can shadow git for one case.
  const preflight = (shim = "") =>
    runBash(`${fns()}\n${shim}\nVERSION=0.20.1\npreflight_repo\necho "ok $CURRENT_VERSION"`, work);
  const step4 = (shim = "") => runBash(`${fns()}\n${shim}\nVERSION=0.20.1\npush_release\necho step4-done`, work);
  const rev = (ref: string) => git("rev-parse", ref).toString().trim();
  const originRev = (ref: string) =>
    execFileSync("git", ["rev-parse", ref], { cwd: join(root, "origin.git"), stdio: "pipe", env: GIT_ENV })
      .toString()
      .trim();
  // Only ls-remote fails; fetch and push still reach origin, so a refusal is
  // the ls-remote one, not a side effect of origin being gone.
  const lsRemoteDown =
    'git() { if [ "$1" = ls-remote ]; then echo "fatal: ls-remote down" >&2; return 128; fi; command git "$@"; }';
  const releaseCommit = () => {
    writePkg("0.20.1");
    git("commit", "-qam", "v0.20.1");
    git("tag", "-a", "v0.20.1", "-m", "v0.20.1");
  };
  // origin/main gains a commit HEAD does not have; HEAD stays where it was.
  const advanceOriginMain = () => {
    git("commit", "-q", "--allow-empty", "-m", "after the release");
    git("push", "-q", "origin", "main");
    git("reset", "-q", "--keep", "HEAD~1");
  };

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "f5-resume-"));
    git = initRepoWithOrigin(root);
    work = join(root, "work");
    writePkg("0.20.0");
    git("add", ".");
    git("commit", "-qm", "v0.20.0");
    git("push", "-q", "origin", "main");
  }, GIT_TIMEOUT);
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("tag pushed at HEAD, origin/main moved past HEAD: pre-flight passes and step 4 pushes nothing", () => {
    releaseCommit();
    git("push", "-q", "origin", "main", "--follow-tags");
    advanceOriginMain();
    const originMain = originRev("main");
    const pre = preflight();
    expect(pre.status, pre.out).toBe(0);
    expect(pre.out).toContain("ok 0.20.1");
    const r = step4();
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain("nothing to push");
    expect(r.out).not.toContain("Pushed commit and tag");
    expect(originRev("main")).toBe(originMain);
  });

  it("tag pushed at HEAD, but origin/main does not contain HEAD: refused", () => {
    // origin/main moves on a line without the release commit; only the tag goes up.
    git("commit", "-q", "--allow-empty", "-m", "elsewhere");
    git("push", "-q", "origin", "main");
    git("reset", "-q", "--keep", "HEAD~1");
    releaseCommit();
    git("push", "-q", "origin", "v0.20.1");
    const pre = preflight();
    expect(pre.status).not.toBe(0);
    expect(pre.out).toContain("does not contain");
    expect(pre.out).not.toContain("ok 0.20.1");
    const before = originRev("main");
    const r = step4();
    expect(r.status).not.toBe(0);
    expect(r.out).not.toContain("nothing to push");
    expect(originRev("main")).toBe(before);
  });

  it("tag pushed at HEAD, origin/main behind HEAD (only the tag went up): pushes main as before", () => {
    releaseCommit();
    git("push", "-q", "origin", "v0.20.1");
    const pre = preflight();
    expect(pre.status, pre.out).toBe(0);
    const r = step4();
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain("Pushed commit and tag");
    expect(originRev("main")).toBe(rev("HEAD"));
  });

  it("tag on origin at another commit: refused in the pre-flight and in step 4", () => {
    releaseCommit();
    git("push", "-q", "origin", "main");
    // origin's v0.20.1 names the commit before the release; the local one names HEAD.
    git("tag", "-a", "v0.20.1-other", "-m", "other", "HEAD~1");
    git("push", "-q", "origin", "refs/tags/v0.20.1-other:refs/tags/v0.20.1");
    git("tag", "-d", "v0.20.1-other");
    advanceOriginMain();
    const pre = preflight();
    expect(pre.status).not.toBe(0);
    expect(pre.out).toContain("behind origin/main");
    expect(pre.out).not.toContain("nothing to push");
    // Even with main current, step 4 still refuses the drift.
    git("merge", "-q", "--ff-only", "origin/main");
    git("reset", "-q", "--keep", "HEAD~1");
    const r = step4();
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("exists on origin");
  });

  it("tag local-only at HEAD: pre-flight passes and step 4 pushes commit and tag", () => {
    releaseCommit();
    const pre = preflight();
    expect(pre.status, pre.out).toBe(0);
    const r = step4();
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain("Pushed commit and tag");
    expect(originRev("main")).toBe(rev("HEAD"));
    expect(originRev("v0.20.1")).toBe(rev("v0.20.1"));
  });

  it("tag local-only at HEAD, origin/main moved on: still refused as behind", () => {
    releaseCommit();
    advanceOriginMain();
    const pre = preflight();
    expect(pre.status).not.toBe(0);
    expect(pre.out).toContain("behind origin/main");
  });

  it("fresh release: unchanged -- pre-flight passes, step 3's tag is pushed in step 4", () => {
    const pre = preflight();
    expect(pre.status, pre.out).toBe(0);
    expect(pre.out).toContain("0.20.0 -> 0.20.1");
    releaseCommit();
    const r = step4();
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain("Pushed commit and tag");
    expect(originRev("v0.20.1")).toBe(rev("v0.20.1"));
  });

  it("ls-remote failing on a resume with the tag at HEAD: fails closed in the pre-flight and in step 4", () => {
    releaseCommit();
    git("push", "-q", "origin", "main", "--follow-tags");
    advanceOriginMain();
    const before = originRev("main");
    const pre = preflight(lsRemoteDown);
    expect(pre.status).not.toBe(0);
    expect(pre.out).toContain("ls-remote");
    expect(pre.out).not.toContain("ok 0.20.1");
    const r = step4(lsRemoteDown);
    expect(r.status).not.toBe(0);
    expect(r.out).toContain("ls-remote");
    expect(r.out).not.toContain("nothing to push");
    expect(r.out).not.toContain("step4-done");
    expect(originRev("main")).toBe(before);
  });
});
