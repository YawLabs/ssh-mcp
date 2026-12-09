import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Server } from "ssh2";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// The MCP server is ONE event loop. A synchronous child process (execFileSync) freezes
// it for the child's whole lifetime: every other tool call, every pooled connection's
// keepalive, and the ssh2 handshakes in flight. These tests put a deliberately slow
// stand-in in front of every ssh / ssh-keygen / ssh-add / ssh-keyscan / cygpath spawn
// (a node script that sleeps, then either runs the real binary or fails) and check that
// the loop keeps turning while one is running:
//
//   - a 50ms setInterval keeps ticking (its worst gap stays far below the sleep), and
//   - an unrelated operation started meanwhile finishes long before the slow spawn does.
//
// Under the old synchronous code both fail: the interval's worst gap is at least the
// sleep, and the second operation waits behind it.
//
// Hermetic: the slow wrapper is injected at the node:child_process boundary (both the
// sync and the async entry points, so the same test measures either implementation),
// every `ssh` gets `-F <temp config>` naming a temp known_hosts file, and the only SSH
// servers are local ssh2 servers on 127.0.0.1.
// ---------------------------------------------------------------------------

const slow = vi.hoisted(() => ({
  active: false,
  ms: 2000,
  /** "real": sleep, then run the real binary with the same argv. "fail": sleep, then exit 1. */
  mode: "real" as "real" | "fail",
  script: "",
  sshConfig: "",
  calls: [] as string[],
}));

const SLOWED = new Set(["ssh", "ssh-keygen", "ssh-add", "ssh-keyscan", "ssh-agent", "cygpath"]);

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const redirect = (cmd: string, args: readonly string[]): [string, string[]] | null => {
    // cygpath runs by full path (the one beside the ssh: msysRootMapper), so match the base name.
    const name = (cmd.split(/[\\/]/).pop() ?? cmd).replace(/\.exe$/i, "");
    if (!slow.active || !SLOWED.has(name)) return null;
    slow.calls.push(`${cmd} ${args.join(" ")}`);
    const real = cmd === "ssh" ? ["-F", slow.sshConfig, ...args] : [...args];
    return [process.execPath, [slow.script, String(slow.ms), slow.mode, cmd, ...real]];
  };
  const execFileSync = ((cmd: string, args: string[], opts?: unknown) => {
    const r = redirect(cmd, args ?? []);
    return r ? actual.execFileSync(r[0], r[1], opts as never) : actual.execFileSync(cmd, args, opts as never);
  }) as typeof actual.execFileSync;
  const execFile = ((cmd: string, args: string[], opts: unknown, cb: unknown) => {
    const r = redirect(cmd, args ?? []);
    return r
      ? actual.execFile(r[0], r[1], opts as never, cb as never)
      : actual.execFile(cmd, args, opts as never, cb as never);
  }) as typeof actual.execFile;
  return { ...actual, execFileSync, execFile };
});

const { clearKnownHostTypeCache, clearSshConfigCache, connect, formatDiagnostics } = await import("../ssh.js");
const { ConnectionPool } = await import("../pool.js");
const diagnoseModule = await import("../diagnose.js");
const envModule = await import("../env.js");

const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-async-"));
const knownHostsFile = join(dir, "known_hosts").replaceAll("\\", "/");
slow.script = join(dir, "slow.cjs");
slow.sshConfig = join(dir, "ssh_config").replaceAll("\\", "/");
writeFileSync(
  slow.script,
  [
    'const { spawnSync } = require("node:child_process");',
    "const [ms, mode, cmd, ...args] = process.argv.slice(2);",
    "setTimeout(() => {",
    '  if (mode === "real") {',
    '    const r = spawnSync(cmd, args, { stdio: "inherit", windowsHide: true });',
    "    process.exit(r.status ?? 1);",
    "  }",
    '  process.stderr.write(cmd + ": slow fake failed\\n");',
    "  process.exit(1);",
    "}, Number(ms));",
  ].join("\n"),
);
// Every `ssh -G` (resolveConfig, configLookup) reads only this file: the temp known_hosts,
// no global files, nothing from the developer's own ~/.ssh/config.
writeFileSync(slow.sshConfig, `Host *\n  UserKnownHostsFile ${knownHostsFile}\n  GlobalKnownHostsFile none\n`);

const realChildProcess = await vi.importActual<typeof import("node:child_process")>("node:child_process");
const hasOpenSsh = (() => {
  try {
    realChildProcess.execFileSync("ssh", ["-G", "-F", slow.sshConfig, "--", "x"], { stdio: "pipe" });
    realChildProcess.execFileSync("ssh-keygen", ["-F", "x", "-f", knownHostsFile], { stdio: "pipe" });
    return true;
  } catch (e) {
    // ssh-keygen -F exits 1 for "no match" (and the file need not exist); only ENOENT is "absent".
    return (e as { code?: string }).code !== "ENOENT";
  }
})();

/** An ed25519 host key in OpenSSH format (what ssh2 parses), and its known_hosts base64 blob. */
function hostKeyPair(): { privatePem: string; b64: string } {
  const { private: priv, public: pub } = ed25519KeyPair();
  return { privatePem: priv, b64: pub.split(" ")[1] };
}

interface LocalServer {
  port: number;
  b64: string;
  close: () => Promise<void>;
}

/** A local ssh2 server: password "pw", every exec answers "hi" with exit 0. */
async function startServer(): Promise<LocalServer> {
  const { privatePem, b64 } = hostKeyPair();
  const server = new Server({ hostKeys: [privatePem] }, (client) => {
    client.on("authentication", (ctx) =>
      ctx.method === "password" && ctx.password === "pw" ? ctx.accept() : ctx.reject(),
    );
    client.on("ready", () => {
      client.on("session", (accept) => {
        const session = accept();
        session.on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write("hi\n");
          stream.exit(0);
          stream.end();
        });
      });
    });
    client.on("error", () => {});
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    b64,
    // Does not wait for clients a test left open: close() would hold afterAll until they end.
    close: async () => {
      server.close();
    },
  };
}

/**
 * Runs `work` with a 50ms interval ticking beside it and returns the largest gap the
 * interval saw. A blocked event loop shows up as one gap the length of the block.
 */
async function worstTickGap<T>(work: () => Promise<T> | T): Promise<{ gap: number; value: T }> {
  let last = performance.now();
  let gap = 0;
  const timer = setInterval(() => {
    const now = performance.now();
    gap = Math.max(gap, now - last);
    last = now;
  }, 50);
  try {
    const value = await work();
    const now = performance.now();
    gap = Math.max(gap, now - last);
    return { gap, value };
  } finally {
    clearInterval(timer);
  }
}

afterEach(() => {
  slow.active = false;
  slow.mode = "real";
  slow.calls.length = 0;
  delete process.env.SSH_MCP_STRICT_HOSTKEYS;
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const SLOW_MS = 2000;
// Far below SLOW_MS, far above a healthy loop's jitter on a loaded CI box.
const MAX_GAP_MS = 700;

describe.skipIf(!hasOpenSsh)("the dial path never blocks the event loop on a subprocess", () => {
  // Only this block dials, so only it starts servers: a startServer failure (a port bind
  // error) must not take down the diagnostics and runArgsAsync blocks, and a machine with
  // no OpenSSH (this block skipped) starts none.
  let servers: LocalServer[] = [];

  beforeAll(async () => {
    servers = [await startServer(), await startServer(), await startServer()];
    writeFileSync(knownHostsFile, servers.map((s) => `[127.0.0.1]:${s.port} ssh-ed25519 ${s.b64}\n`).join(""));
  });

  afterAll(async () => {
    await Promise.all(servers.map((s) => s.close()));
  });

  it("a connect whose ssh -G and known_hosts lookups are slow keeps a 50ms interval ticking", async () => {
    clearSshConfigCache();
    clearKnownHostTypeCache();
    slow.active = true;
    slow.ms = SLOW_MS;
    const { gap, value: client } = await worstTickGap(() =>
      connect({ host: "127.0.0.1", port: servers[0].port, username: "u", password: "pw" }),
    );
    client.end();
    // The verifier really ran against the slow ssh-keygen (and accepted the pinned key).
    expect(slow.calls.some((c) => c.startsWith("ssh-keygen -F [127.0.0.1]:"))).toBe(true);
    expect(gap).toBeLessThan(MAX_GAP_MS);
  });

  it("a pooled exec started while another host's handshake waits on ssh-keygen finishes first", async () => {
    clearSshConfigCache();
    clearKnownHostTypeCache();
    const pool = new ConnectionPool();
    try {
      const warm = { host: "127.0.0.1", port: servers[1].port, username: "u", password: "pw" };
      // Pooled BEFORE anything is slowed, so the exec below needs no spawn at all.
      await pool.withConnection(warm, async () => undefined);
      slow.active = true;
      slow.ms = SLOW_MS;
      const started = performance.now();
      const slowDial = connect({ host: "127.0.0.1", port: servers[2].port, username: "u", password: "pw" });
      let slowDone = false;
      void slowDial.then(
        () => {
          slowDone = true;
        },
        () => {
          slowDone = true;
        },
      );
      await new Promise((r) => setTimeout(r, 100));
      const { exec } = await import("../ssh.js");
      const out = await pool.withConnection(warm, (c) => exec(c, "echo hi"));
      const execMs = performance.now() - started;
      expect(out.stdout.trim()).toBe("hi");
      expect(slowDone).toBe(false);
      expect(execMs).toBeLessThan(SLOW_MS);
      (await slowDial).end();
    } finally {
      await pool.drain();
    }
  });

  it("the verifier still REJECTS a key that does not match the pinned one, through the async lookups", async () => {
    clearSshConfigCache();
    clearKnownHostTypeCache();
    const other = await startServer();
    try {
      // Pin a DIFFERENT key for this port: a mismatch, which must stay a refusal.
      writeFileSync(
        knownHostsFile,
        [...servers, other]
          .map((s) => `[127.0.0.1]:${s.port} ssh-ed25519 ${s === other ? hostKeyPair().b64 : s.b64}\n`)
          .join(""),
      );
      slow.active = true;
      slow.ms = 200;
      const err = await connect({ host: "127.0.0.1", port: other.port, username: "u", password: "pw" }).then(
        (c) => {
          c.end();
          return null;
        },
        (e: unknown) => e as Error,
      );
      expect(err).not.toBeNull();
      expect(String(err?.message)).toContain("does NOT match the known_hosts entry");
    } finally {
      writeFileSync(knownHostsFile, servers.map((s) => `[127.0.0.1]:${s.port} ssh-ed25519 ${s.b64}\n`).join(""));
      await other.close();
    }
  });

  it("strict mode still refuses an unpinned host, through the async lookups", async () => {
    clearSshConfigCache();
    clearKnownHostTypeCache();
    const other = await startServer(); // never written to known_hosts
    try {
      process.env.SSH_MCP_STRICT_HOSTKEYS = "1";
      slow.active = true;
      slow.ms = 200;
      const err = await connect({ host: "127.0.0.1", port: other.port, username: "u", password: "pw" }).then(
        (c) => {
          c.end();
          return null;
        },
        (e: unknown) => e as Error,
      );
      expect(String(err?.message)).toContain("strict mode (SSH_MCP_STRICT_HOSTKEYS=1) requires one");
    } finally {
      await other.close();
    }
  });
});

describe("diagnostics and env tools never block the event loop on a subprocess", () => {
  // [name, call, spawns on every machine]. The others reach a subprocess only when the
  // machine has something to ask about (an agent socket, ~/.ssh keys, a known_hosts file).
  const cases: Array<[string, () => unknown, boolean]> = [
    ["checkSshAgent", () => diagnoseModule.checkSshAgent(), process.platform === "win32"],
    ["configLookup", () => diagnoseModule.configLookup("127.0.0.1"), true],
    ["checkKnownHosts", () => diagnoseModule.checkKnownHosts("127.0.0.1", 2222), false],
    ["diagnose", () => diagnoseModule.diagnose("127.0.0.1", 2222), true],
    ["ensureAgent", () => envModule.ensureAgent(), process.platform === "win32"],
    ["listSshKeysDetailed", () => envModule.listSshKeysDetailed(), false],
    ["testConnection", () => envModule.testConnection("127.0.0.1", 2222), true],
    ["checkGitSsh", () => envModule.checkGitSsh("127.0.0.1"), true],
    ["fixKnownHosts", () => envModule.fixKnownHosts("127.0.0.1", 2222), true],
    ["formatDiagnostics (auto-diagnose)", () => formatDiagnostics("127.0.0.1", undefined, { kind: "unknown" }), false],
  ];
  for (const [name, run, alwaysSpawns] of cases) {
    it(`${name} keeps a 50ms interval ticking while its subprocess sleeps`, async () => {
      clearSshConfigCache();
      slow.active = true;
      slow.mode = "fail";
      slow.ms = 1000;
      const { gap } = await worstTickGap(async () => run());
      if (alwaysSpawns) expect(slow.calls.length).toBeGreaterThan(0);
      if (slow.calls.length > 0) expect(gap).toBeLessThan(MAX_GAP_MS);
    });
  }

  it("a diagnostic that waits on a slow subprocess does not hold up a concurrent one", async () => {
    clearSshConfigCache();
    slow.active = true;
    slow.mode = "fail";
    slow.ms = SLOW_MS;
    const started = performance.now();
    const first = Promise.resolve(diagnoseModule.configLookup("127.0.0.1"));
    // A pure, spawn-free call: it must come back at once, not after the sleep.
    const second = await Promise.resolve(diagnoseModule.checkSshKeys());
    const secondMs = performance.now() - started;
    expect(second.status).toBeDefined();
    expect(secondMs).toBeLessThan(MAX_GAP_MS);
    await first;
  });
});

describe("runArgsAsync", () => {
  const { runArgsAsync } = diagnoseModule as unknown as {
    runArgsAsync: (
      cmd: string,
      args: string[],
      options?: { env?: Record<string, string | undefined>; timeoutMs?: number },
    ) => Promise<{ stdout: string; ok: boolean; exitCode?: number }>;
  };
  const node = process.execPath;

  it("returns trimmed stdout alone on success (stderr is dropped, as runArgs does)", async () => {
    const r = await runArgsAsync(node, ["-e", "process.stdout.write('out\\n'); process.stderr.write('err\\n')"]);
    expect(r).toEqual({ stdout: "out", ok: true });
  });

  it("joins stdout and stderr on failure", async () => {
    const r = await runArgsAsync(node, [
      "-e",
      "process.stdout.write('out\\n'); process.stderr.write('err\\n'); process.exit(3)",
    ]);
    expect(r).toEqual({ stdout: "out\nerr", ok: false, exitCode: 3 });
  });

  it("the sync runArgs reports the same exit status, and neither does on a spawn failure", async () => {
    const script = "process.stdout.write('out\\n'); process.stderr.write('err\\n'); process.exit(3)";
    expect(diagnoseModule.runArgs(node, ["-e", script])).toEqual({ stdout: "out\nerr", ok: false, exitCode: 3 });
    const missing = "ssh-mcp-no-such-binary-for-test";
    expect(diagnoseModule.runArgs(missing, [])).not.toHaveProperty("exitCode");
    expect(await runArgsAsync(missing, [])).not.toHaveProperty("exitCode");
  });

  it("says 'timed out' in words when it kills a child at its timeout", async () => {
    const r = await runArgsAsync(node, ["-e", "setTimeout(() => {}, 60000)"], { timeoutMs: 300 });
    expect(r.ok).toBe(false);
    expect(r.stdout).toContain("timed out after 0.3s and was killed");
  });

  it("closes the child's stdin, so a read gets EOF at once instead of waiting for the timeout", async () => {
    const started = performance.now();
    const r = await runArgsAsync(
      node,
      ["-e", "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>{process.stdout.write('eof:'+d.length)})"],
      { timeoutMs: 5000 },
    );
    expect(r).toEqual({ stdout: "eof:0", ok: true });
    expect(performance.now() - started).toBeLessThan(4000);
  });

  it("applies env overrides, deleting a key mapped to undefined", async () => {
    process.env.SSH_MCP_ASYNC_TEST_DROP = "x";
    try {
      const r = await runArgsAsync(
        node,
        [
          "-e",
          "process.stdout.write(String(process.env.SSH_MCP_ASYNC_TEST_DROP)+','+process.env.SSH_MCP_ASYNC_TEST_SET)",
        ],
        { env: { SSH_MCP_ASYNC_TEST_DROP: undefined, SSH_MCP_ASYNC_TEST_SET: "y" } },
      );
      expect(r).toEqual({ stdout: "undefined,y", ok: true });
    } finally {
      delete process.env.SSH_MCP_ASYNC_TEST_DROP;
    }
  });

  it("folds a spawn failure into ok:false rather than rejecting", async () => {
    const r = await runArgsAsync("ssh-mcp-no-such-binary-anywhere", []);
    expect(r.ok).toBe(false);
    expect(r.stdout).toContain("ENOENT");
  });
});
