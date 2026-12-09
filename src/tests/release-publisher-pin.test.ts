import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

// The mcp-publisher pin in release.sh, EXECUTED: the helpers are lifted out of
// the script by name (as release-registry-token does) and run in bash on their
// own. No network: the download is a stubbed mcp_publisher_fetch that copies a
// local fake tarball, and the fake "mcp-publisher" is a shell script that
// prints a version banner.
const SCRIPT = readFileSync(resolve(__dirname, "../../release.sh"), "utf8");

function extractFn(name: string): string {
  const oneLine = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{.*\\}$`, "m"));
  if (oneLine) return oneLine[0];
  const block = SCRIPT.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "m"));
  if (!block) throw new Error(`release.sh has no ${name}() helper`);
  return block[0];
}

function pinnedVersionLine(): string {
  const m = SCRIPT.match(/^MCP_PUBLISHER_VERSION=.*$/m);
  if (!m) throw new Error("release.sh has no top-level MCP_PUBLISHER_VERSION=");
  return m[0];
}

const hasBash = spawnSync("bash", ["-c", "exit 0"]).status === 0;

const HELPERS = [
  "info",
  "warn",
  "fail",
  "mcp_publisher_arch",
  "mcp_publisher_pinned_sha256",
  "mcp_publisher_sha256",
  "mcp_publisher_version_ok",
  "mcp_publisher_fetch",
  "mcp_publisher_install",
];

function runBash(body: string, opts: { cwd?: string } = {}) {
  const colours = SCRIPT.match(/^RED=[\s\S]*?^NC=.*$/m)?.[0] ?? "";
  const prelude = [colours, pinnedVersionLine(), ...HELPERS.map(extractFn)].join("\n");
  const r = spawnSync("bash", ["-s"], {
    cwd: opts.cwd,
    input: `set -euo pipefail\n${prelude}\n${body}`,
    encoding: "utf8",
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

// Copied from registry_1.8.23_checksums.txt (the v1.8.23 release asset).
const PINNED: Record<string, string> = {
  darwin_amd64: "6f322f40c026617fa52d12fc759a180cb39a1b5faa4f6952d214985cb5dbb734",
  darwin_arm64: "8de65360d7f6334132f71418459eed525932f57f664bfaf1b9923b9df35c3a00",
  linux_amd64: "d338561760933e87af6dfce4673b0b9e76d2bb7b954f8d090a9285a77a2d449c",
  linux_arm64: "e51a5525015dafba9ec38a5a2efc624b9a224c0a5f6263332656b6e7ed53edf8",
  windows_amd64: "69addf31645af2fb8f2ca488efb5176237441f4b18e36f4fd55f9520a8980bcc",
  windows_arm64: "fb9ca557dcdcf13936b50f1ad06049c728d26c0682d99ce1ffc186bdcb2bbdd6",
};

describe("release.sh mcp-publisher pin (static)", () => {
  it("pins v1.8.23 and never downloads releases/latest", () => {
    expect(pinnedVersionLine()).toBe("MCP_PUBLISHER_VERSION=1.8.23");
    // Code only: the pin's own comment names releases/latest to say why not.
    expect(SCRIPT).not.toMatch(/^[^#\n]*releases\/latest/m);
    expect(SCRIPT).toMatch(
      /releases\/download\/v\$\{MCP_PUBLISHER_VERSION\}\/mcp-publisher_\$\{os\}_\$\{arch\}\.tar\.gz/,
    );
  });
});

describe.skipIf(!hasBash)("release.sh mcp_publisher_pinned_sha256", () => {
  it.each(Object.entries(PINNED))("%s is the checksums-asset value", (osArch, sha) => {
    const r = runBash(`mcp_publisher_pinned_sha256 ${osArch}`);
    expect(r.status).toBe(0);
    expect(r.out.trim()).toBe(sha);
  });
  it.each(["linux_riscv64", "freebsd_amd64", "windows_386", "_"])("has no hash for %s", (osArch) => {
    const r = runBash(`mcp_publisher_pinned_sha256 ${osArch}`);
    expect(r.status).not.toBe(0);
    expect(r.out.trim()).toBe("");
  });
});

describe.skipIf(!hasBash)("release.sh mcp_publisher_arch", () => {
  it.each([
    ["Git Bash under x64 emulation on ARM64", "windows x86_64 '' AMD64 'ARMv8 (64-bit) Family 8 Model 1'", "arm64"],
    ["native ARM64 Windows", "windows x86_64 '' ARM64 'ARMv8 (64-bit)'", "arm64"],
    ["WOW64 on ARM64", "windows i686 ARM64 x86 'ARMv8 (64-bit)'", "arm64"],
    ["x64 Windows", "windows x86_64 '' AMD64 'Intel64 Family 6 Model 154'", "amd64"],
    ["linux aarch64", "linux aarch64 '' '' ''", "arm64"],
    ["darwin x86_64", "darwin x86_64 '' '' ''", "amd64"],
  ])("%s -> %s", (_label, args, want) => {
    expect(runBash(`mcp_publisher_arch ${args}`).out.trim()).toBe(want);
  });
});

describe.skipIf(!hasBash)("release.sh mcp_publisher_version_ok", () => {
  it.each([
    ["2026/12/09 00:34:37 mcp-publisher 1.8.23 (commit: abc, built: x)", 0],
    ["mcp-publisher 1.8.23", 0],
    ["mcp-publisher 1.8.22 (commit: abc)", 1],
    ["mcp-publisher 1.8.230 (commit: abc)", 1],
    ["mcp-publisher 11.8.23 (commit: abc)", 1],
    ["", 1],
  ])("%j -> %i", (out, status) => {
    expect(runBash(`mcp_publisher_version_ok '${out}'`).status).toBe(status);
  });
});

describe.skipIf(!hasBash)("release.sh mcp_publisher_fetch", () => {
  it("bounds the download with a connect timeout and a total time limit, and fails on HTTP errors", () => {
    const r = runBash('curl() { echo "CURL $*"; }\nmcp_publisher_fetch https://example.invalid/x.tar.gz /tmp/out');
    expect(r.status).toBe(0);
    expect(r.out).toMatch(/CURL .*--connect-timeout \d+/);
    expect(r.out).toMatch(/CURL .*--max-time \d+/);
    expect(r.out).toMatch(/CURL .*-f/);
    expect(r.out).toContain("-o /tmp/out https://example.invalid/x.tar.gz");
  });
});

describe.skipIf(!hasBash)("release.sh mcp_publisher_install", () => {
  let dir: string;
  let d: string; // forward-slash form for bash
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "release-mp-"));
    d = dir.replace(/\\/g, "/");
    // Two fake tarballs, each holding a script "mcp-publisher" printing a banner.
    for (const [name, banner] of [
      ["good", "mcp-publisher 1.8.23 (commit: fake)"],
      ["tampered", "mcp-publisher 1.8.23 (commit: EVIL)"],
    ]) {
      const src = join(dir, `src-${name}`);
      mkdirSync(src);
      writeFileSync(join(src, "mcp-publisher"), `#!/bin/sh\necho "${banner}"\n`, { mode: 0o755 });
      const t = spawnSync("tar", ["czf", `../${name}.tar.gz`, "mcp-publisher"], { cwd: src });
      if (t.status !== 0) throw new Error(`tar failed: ${t.stderr}`);
    }
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  // The pinned hash is stubbed to the GOOD fake tarball's hash (the real table
  // is pinned above); the fetch stub copies $SERVE and records the URL.
  function stubs(serve: "good" | "tampered") {
    return [
      `GOOD_SHA=$(mcp_publisher_sha256 "${d}/good.tar.gz")`,
      'mcp_publisher_pinned_sha256() { case "$1" in linux_amd64) echo "$GOOD_SHA" ;; *) return 1 ;; esac; }',
      `mcp_publisher_fetch() { echo "FETCHED $1"; cp "${d}/${serve}.tar.gz" "$2"; }`,
      `MP="${d}/bin/mcp-publisher-v1.8.23-linux_amd64"`,
    ].join("\n");
  }

  it("installs a download whose SHA-256 matches the pin, from the pinned URL, with a sidecar", () => {
    const r = runBash(`${stubs("good")}\nmcp_publisher_install linux amd64 "$MP"\n"$MP" --version\ncat "$MP.sha256"`);
    expect(r.status).toBe(0);
    expect(r.out).toContain(
      "FETCHED https://github.com/modelcontextprotocol/registry/releases/download/v1.8.23/mcp-publisher_linux_amd64.tar.gz",
    );
    expect(r.out).toContain("mcp-publisher 1.8.23 (commit: fake)");
    expect(r.out).toMatch(/tarball=[0-9a-f]{64}\nbinary=[0-9a-f]{64}/);
  });

  it("refuses a tampered tarball and installs nothing", () => {
    const r = runBash(`${stubs("tampered")}\nmcp_publisher_install linux amd64 "$MP"\necho REACHED`);
    expect(r.status).toBe(1);
    expect(r.out).not.toContain("REACHED");
    expect(r.out).toMatch(/SHA-256 is [0-9a-f]{64}, expected [0-9a-f]{64} -- refusing to install it/);
    expect(existsSync(join(dir, "bin", "mcp-publisher-v1.8.23-linux_amd64"))).toBe(false);
  });

  it("refuses an OS/arch with no pinned hash before downloading anything", () => {
    const r = runBash(`${stubs("good")}\nmcp_publisher_install linux riscv64 "$MP"\necho REACHED`);
    expect(r.status).toBe(1);
    expect(r.out).not.toContain("REACHED");
    expect(r.out).not.toContain("FETCHED");
    expect(r.out).toContain("No pinned mcp-publisher 1.8.23 checksum for linux/riscv64");
  });

  it("reuses a verified cached binary that reports the pinned version", () => {
    const r = runBash(
      `${stubs("good")}\nmcp_publisher_install linux amd64 "$MP" >/dev/null\necho SECOND\nmcp_publisher_install linux amd64 "$MP"`,
    );
    expect(r.status).toBe(0);
    const second = r.out.slice(r.out.indexOf("SECOND"));
    expect(second).not.toContain("FETCHED");
    expect(second).toContain("hash-verified");
  });

  it("replaces a cached binary that reports another version, even with a matching sidecar", () => {
    // A cached binary whose sidecar is consistent but which reports 1.7.0.
    const r = runBash(
      [
        stubs("good"),
        'mkdir -p "$(dirname "$MP")"',
        `printf '#!/bin/sh\\necho "mcp-publisher 1.7.0 (commit: old)"\\n' > "$MP"`,
        'chmod +x "$MP"',
        'printf "tarball=%s\\nbinary=%s\\n" "$GOOD_SHA" "$(mcp_publisher_sha256 "$MP")" > "$MP.sha256"',
        'mcp_publisher_install linux amd64 "$MP"',
        '"$MP" --version',
      ].join("\n"),
    );
    expect(r.status).toBe(0);
    expect(r.out).toContain("FETCHED");
    expect(r.out).toContain("mcp-publisher 1.8.23 (commit: fake)");
    expect(r.out).not.toContain("1.7.0 (commit: old)\n");
  });

  it("replaces a cached binary with no sidecar (hand-copied or cached by an older script)", () => {
    const r = runBash(
      [
        stubs("good"),
        'mkdir -p "$(dirname "$MP")"',
        `printf '#!/bin/sh\\necho "mcp-publisher 1.8.23 (commit: hand)"\\n' > "$MP"`,
        'chmod +x "$MP"',
        'mcp_publisher_install linux amd64 "$MP"',
        '"$MP" --version',
      ].join("\n"),
    );
    expect(r.status).toBe(0);
    expect(r.out).toContain("FETCHED");
    expect(r.out).toContain("mcp-publisher 1.8.23 (commit: fake)");
  });

  it("fails clearly when neither sha256sum nor shasum is available", () => {
    // stubs() computes GOOD_SHA first, so PATH is emptied only after it.
    const r = runBash(`${stubs("good")}\nPATH=/nonexistent\nmcp_publisher_install linux amd64 "$MP"`);
    expect(r.status).toBe(1);
    expect(r.out).toContain("Neither sha256sum nor shasum");
    expect(r.out).not.toContain("FETCHED");
  });
});

describe("release.sh step 7 uses the pin", () => {
  it("installs through mcp_publisher_install and checks the version before the login", () => {
    const step7 = SCRIPT.indexOf('step 7 "');
    const install = SCRIPT.indexOf("mcp_publisher_install ", step7);
    const versionCheck = SCRIPT.indexOf("mcp_publisher_version_ok ", step7);
    const login = SCRIPT.indexOf("mcp_registry_login >/dev/null", step7);
    expect(install).toBeGreaterThan(step7);
    expect(versionCheck).toBeGreaterThan(install);
    expect(login).toBeGreaterThan(versionCheck);
  });
});
