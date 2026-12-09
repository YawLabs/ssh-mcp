import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

// The MCP Registry credential check in release.sh, EXECUTED: the helpers are
// lifted out of the script by name (as f5-release-guards does) and run in bash
// on their own, so these pin the code as it ships. Every token here is an
// obviously fake value; none is a real credential.
const SCRIPT = readFileSync(resolve(__dirname, "../../release.sh"), "utf8");

function extractFn(name: string): string {
  const oneLine = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{.*\\}$`, "m"));
  if (oneLine) return oneLine[0];
  const block = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "m"));
  if (!block) throw new Error(`release.sh has no ${name}() helper`);
  return block[0];
}

// The pre-flight's registry block, as it ships: the `if [ -f server.json ]`
// block whose body calls resolve_registry_auth, before preflight_repo.
function preflightBlock(): string {
  const m = SCRIPT.match(/^if \[ -f server\.json \]; then\n {2}resolve_registry_auth\n[\s\S]*?^fi$/m);
  if (!m) throw new Error("release.sh has no pre-flight resolve_registry_auth block");
  return m[0];
}

const hasBash = spawnSync("bash", ["-c", "exit 0"]).status === 0;

const HELPERS = [
  "info",
  "warn",
  "fail",
  "version_gt",
  "registry_token_accepted",
  "registry_token_problem",
  "resolve_registry_auth",
  "mcp_publisher_reads_token_env",
  "mcp_registry_login",
];

const GHP = "ghp_FAKEfakeFAKEfake0000000000000000000000";
const GHO = "gho_FAKEfakeFAKEfake0000000000000000000000";
const PAT = "github_pat_FAKEfakeFAKEfake00000000000000000000";

function runBash(body: string, opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) {
  const colours = SCRIPT.match(/^RED=[\s\S]*?^NC=.*$/m)?.[0] ?? "";
  const prelude = [colours, ...HELPERS.map(extractFn)].join("\n");
  const env = { ...process.env, ...opts.env };
  // The caller's own credential must never leak into a case.
  delete env.MCP_REGISTRY_TOKEN;
  delete env.MCP_GITHUB_TOKEN;
  if (opts.env?.MCP_REGISTRY_TOKEN !== undefined) env.MCP_REGISTRY_TOKEN = opts.env.MCP_REGISTRY_TOKEN;
  const r = spawnSync("bash", ["-s"], {
    cwd: opts.cwd,
    env,
    input: `set -euo pipefail\n${prelude}\n${body}`,
    encoding: "utf8",
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe.skipIf(!hasBash)("release.sh registry_token_accepted", () => {
  it("accepts a classic ghp_ PAT", () => {
    expect(runBash(`registry_token_accepted "${GHP}"`).status).toBe(0);
  });
  it.each([
    ["gho_ OAuth", GHO],
    ["fine-grained github_pat_", PAT],
    ["ghs_ app", "ghs_FAKE"],
    ["empty", ""],
    ["prefix-less", "FAKEtoken"],
  ])("refuses a %s token", (_label, tok) => {
    expect(runBash(`registry_token_accepted "${tok}"`).status).toBe(1);
  });
  // These used to pass the ghp_* glob and fail only at the step-7 login, after npm
  // and the GitHub release had shipped. $'...' so the CR / space are real bytes.
  it.each([
    ["a bare ghp_ prefix", "ghp_"],
    ["a trailing CR (CRLF ~/.bash_profile)", "ghp_FAKEfake0000\\r"],
    ["a trailing space", "ghp_FAKEfake0000 "],
    // A classic PAT is ghp_ plus base62: an underscore after the prefix is
    // never one (the old [A-Za-z0-9_] class let it through).
    ["an underscore after the prefix", "ghp_FAKE_fake0000"],
    ["a doubled prefix underscore", "ghp__FAKEfake0000"],
  ])("refuses %s, and says why without echoing it", (_label, tok) => {
    const r = runBash(`registry_token_accepted $'${tok}' && echo ACCEPTED; registry_token_problem $'${tok}'`);
    expect(r.out).not.toContain("ACCEPTED");
    expect(r.out).toContain("not a complete classic token");
    expect(r.out).not.toContain("FAKEfake");
  });
});

describe.skipIf(!hasBash)("release.sh resolve_registry_auth", () => {
  it("passes a ghp_ token through to MCP_REGISTRY_LOGIN_TOKEN, printing nothing of it", () => {
    const r = runBash('resolve_registry_auth\n[ "$MCP_REGISTRY_LOGIN_TOKEN" = "$MCP_REGISTRY_TOKEN" ] && echo SAME', {
      env: { MCP_REGISTRY_TOKEN: GHP },
    });
    expect(r.status).toBe(0);
    expect(r.out).toContain("SAME");
    expect(r.out).not.toContain(GHP);
  });

  it.each([
    ["gho_", GHO, /gho_ OAuth token[\s\S]*refused OAuth tokens at login since 2026-12-06/],
    ["github_pat_", PAT, /fine-grained github_pat_ token[\s\S]*403/],
    ["empty", "", /unset or empty/],
  ])("refuses a %s token with what, why and how to fix -- never the token", (_label, tok, why) => {
    const r = runBash("resolve_registry_auth\necho REACHED", { env: { MCP_REGISTRY_TOKEN: tok } });
    expect(r.status).toBe(1);
    expect(r.out).not.toContain("REACHED");
    expect(r.out).toMatch(why);
    expect(r.out).toContain("classic personal access token (ghp_)");
    expect(r.out).toContain("read:org");
    expect(r.out).toContain("export MCP_REGISTRY_TOKEN=");
    expect(r.out).toContain("~/.bash_profile");
    if (tok) expect(r.out).not.toContain(tok);
  });

  it("refuses when MCP_REGISTRY_TOKEN is unset", () => {
    const r = runBash("resolve_registry_auth", {});
    expect(r.status).toBe(1);
    expect(r.out).toContain("unset or empty");
  });

  // tailscale-mcp's reference removed the `gh auth token` fallback: gh's token
  // is a gho_ after a browser login, which the registry refuses. Even a gh
  // that would hand out a ghp_ is never consulted.
  describe("no gh fallback", () => {
    let bin: string;
    beforeEach(() => {
      bin = mkdtempSync(join(tmpdir(), "release-gh-"));
      const gh = join(bin, "gh");
      writeFileSync(gh, `#!/bin/sh\ntouch "${bin.replace(/\\/g, "/")}/gh-called"\necho ${GHP}\n`);
      chmodSync(gh, 0o755);
    });
    afterEach(() => rmSync(bin, { recursive: true, force: true }));

    it("does not call gh when MCP_REGISTRY_TOKEN is unset, and refuses", () => {
      const sep = process.platform === "win32" ? ";" : ":";
      const r = runBash('PATH="$GHBIN:$PATH"\nresolve_registry_auth', {
        env: { GHBIN: bin.replace(/\\/g, "/"), PATH: `${bin}${sep}${process.env.PATH ?? ""}` },
      });
      expect(r.status).toBe(1);
      expect(r.out).not.toContain(GHP);
      expect(() => readFileSync(join(bin, "gh-called"))).toThrow();
    });
  });
});

describe.skipIf(!hasBash)("release.sh pre-flight registry check", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "release-preflight-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("refuses a gho_ token when server.json exists", () => {
    writeFileSync(join(dir, "server.json"), "{}");
    const r = runBash(`${preflightBlock()}\necho REACHED`, { cwd: dir, env: { MCP_REGISTRY_TOKEN: GHO } });
    expect(r.status).toBe(1);
    expect(r.out).not.toContain("REACHED");
    expect(r.out).not.toContain(GHO);
  });

  it("accepts a ghp_ token when server.json exists", () => {
    writeFileSync(join(dir, "server.json"), "{}");
    const r = runBash(`${preflightBlock()}\necho REACHED`, { cwd: dir, env: { MCP_REGISTRY_TOKEN: GHP } });
    expect(r.status).toBe(0);
    expect(r.out).toContain("REACHED");
    expect(r.out).not.toContain(GHP);
  });

  it("is skipped when there is no server.json", () => {
    const r = runBash(`${preflightBlock()}\necho REACHED`, { cwd: dir });
    expect(r.status).toBe(0);
    expect(r.out).toContain("REACHED");
  });

  // Before ANY mutation: ahead of the repo pre-flight, the confirmation and step 1.
  it("runs before preflight_repo and step 1, and step 7 re-vets through the same function", () => {
    const block = SCRIPT.indexOf(preflightBlock());
    expect(block).toBeLessThan(SCRIPT.search(/^preflight_repo$/m));
    expect(block).toBeLessThan(SCRIPT.indexOf('step 1 "'));
    const step7 = SCRIPT.indexOf('step 7 "');
    const revet = SCRIPT.indexOf("  resolve_registry_auth\n", step7);
    expect(revet).toBeGreaterThan(step7);
    expect(revet).toBeLessThan(SCRIPT.indexOf("mcp_registry_login >/dev/null", step7));
    // One resolution only: no second, divergent route to the token.
    expect(SCRIPT).not.toMatch(/\$\(gh auth token/);
    expect(SCRIPT).not.toMatch(/^[^#\n]*MCP_REGISTRY_TOKEN:=/m);
  });
});

describe.skipIf(!hasBash)("release.sh mcp-publisher token transport", () => {
  it.each([
    ["2026/12/09 00:34:37 mcp-publisher 1.8.23 (commit: abc, built: x)", 0],
    ["mcp-publisher 1.7.9 (commit: abc)", 0],
    ["mcp-publisher 1.3.6 (commit: abc)", 0],
    ["mcp-publisher 1.3.5 (commit: abc)", 1],
    ["mcp-publisher 1.0.0 (commit: abc)", 1],
    ["", 1],
    ["garbage", 1],
  ])("reads MCP_GITHUB_TOKEN for --version %j: %i", (out, status) => {
    expect(runBash(`mcp_publisher_reads_token_env '${out}'`).status).toBe(status);
  });

  // mcp_bounded stubbed: report the argv and whether the env carries the token.
  const stub =
    'mcp_bounded() { echo "ARGV: $*"; if [ "$(printenv MCP_GITHUB_TOKEN || true)" = "$MCP_REGISTRY_LOGIN_TOKEN" ]; then echo ENV_SET; fi; }\nMP=mcp-publisher\nMCP_REGISTRY_LOGIN_TOKEN=';

  it("passes the token through the environment, not argv, on a current mcp-publisher", () => {
    const r = runBash(
      `${stub}${GHP}\nMCP_TOKEN_VIA_ENV=true\nmcp_registry_login\necho "AFTER:[\${MCP_GITHUB_TOKEN:-}]"`,
    );
    expect(r.status).toBe(0);
    expect(r.out).toContain("ARGV: mcp-publisher login github\n");
    expect(r.out).toContain("ENV_SET");
    expect(r.out).not.toMatch(/ARGV:.*-token/);
    // Scoped to the one command: it does not leak into the script's shell.
    expect(r.out).toContain("AFTER:[]");
  });

  it("falls back to -token on argv for an mcp-publisher too old to read the env", () => {
    const r = runBash(`${stub}${GHP}\nMCP_TOKEN_VIA_ENV=false\nmcp_registry_login`);
    expect(r.status).toBe(0);
    expect(r.out).toMatch(/ARGV: mcp-publisher login github -token ghp_FAKE/);
    expect(r.out).not.toContain("ENV_SET");
  });
});
