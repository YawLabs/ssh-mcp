import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// Lifecycle of the two files that are only ever RUN, never imported:
// src/index.ts (the server's process bootstrap) and bin/ssh-mcp.mjs (the
// launcher). launcher.test.ts already executes the launcher for discovery, the
// version gate and POSIX signal forwarding; this file covers what is left, and
// what no unit test can reach by importing a module:
//
//   * the server's --version short-circuit, which must answer BEFORE main()
//     attaches a stdio transport (an MCP host or a script probing the version
//     must get an answer and an exit, not a server waiting on stdin)
//   * the process.on("exit") backstop, the ONLY thing that reaps a self-spawned
//     ssh-agent when the host closes the pipe -- which fires neither SIGINT nor
//     SIGTERM
//   * the launcher asking EVERY oam it finds, an installed copy winning a tie
//   * the exact argv and stdio the launcher hands oam, `--` included
//   * the launcher mirroring the child's exit status back to the MCP host
//
// Both harnesses execute a COPY of the real file in a throwaway layout, the
// shape launcher.test.ts established. Copies, not the originals, because each
// needs neighbours it cannot have in the repo: stub sibling modules for the
// server, a fabricated oam install for the launcher.

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const INDEX_SRC = join(REPO_ROOT, "src", "index.ts");
const LAUNCHER_SRC = join(REPO_ROOT, "bin", "ssh-mcp.mjs");

const layouts: string[] = [];
// The layouts hold hard links (or, across volumes, full copies) of the Node
// binary, and on a loaded Windows box deleting them all took longer than
// vitest's 10 s default hook timeout: every test passed and the file still
// failed on "Hook timed out in 10000ms". Cleanup is not what this file tests.
afterAll(() => {
  for (const dir of layouts) rmSync(dir, { recursive: true, force: true });
}, 120_000);

function mkLayout(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  layouts.push(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// src/index.ts
// ---------------------------------------------------------------------------

// src/index.ts is pure runtime wiring -- no exports, and every line of it runs
// at import time -- so the only honest test is to execute it. It is also
// type-annotation-free, so the file is already valid ESM: copying it to
// <tmp>/index.mjs and rewriting only its five import specifiers (the static
// ./version.js, and the four main() loads with import()) runs the REAL source
// rather than a paraphrase of it.
//
// Four specifiers point at stubs so the test observes the lifecycle instead of
// opening SSH sockets; the fifth (the MCP SDK) becomes an absolute file URL
// because the temp dir has no node_modules to resolve a bare specifier against.
// The SDK itself stays REAL -- StdioServerTransport's own stdin handling is
// precisely the mechanism the EOF test is about.
const SDK_STDIO_URL = (import.meta as unknown as { resolve(s: string): string }).resolve(
  "@modelcontextprotocol/sdk/server/stdio.js",
);

const STUB_VERSION = "9.9.9-stub";
/** How long the stub server takes to answer a `slow` request. */
const SLOW_MS = 600;

/** A stand-in for a module whose load fails: ssh2 tripping on a runtime crypto gap, say. */
const THROWING_MODULE = 'throw new Error("HEAVY_MODULE_LOAD_FAILED");\n';

// Every stub records what it was asked to do, in order, to a FILE rather than
// to stdout: a process.on("exit") handler must be synchronous, and an async
// stdout write issued from one is truncated by the exiting process on Windows
// pipes -- the same hazard bin/ssh-mcp.mjs uses errSync for.
const STUB_VERSION_MODULE = "export const version = process.env.STUB_VERSION;\n";

const STUB_ENV = [
  'import { appendFileSync } from "node:fs";',
  'export function killStartedAgent() { appendFileSync(process.env.MARK, "kill\\n"); }',
  "",
].join("\n");

const STUB_POOL = [
  'import { appendFileSync } from "node:fs";',
  "export class ConnectionPool {",
  '  drain() { appendFileSync(process.env.MARK, "drain\\n"); }',
  "}",
  "",
].join("\n");

// The stub also answers requests the way the SDK's Protocol does, closely
// enough for the EOF drain: it chains any onmessage already on the transport
// (Protocol.connect calls the prior handler first), answers a `slow` request
// SLOW_MS later through transport.send, drops the answer to a request the
// client cancelled -- ignoring a cancel with a falsy requestId exactly as
// Protocol._oncancel does, so a cancel of id 0 aborts nothing -- and, like
// Protocol._onclose aborting in-flight handlers, drops every answer once
// close() has run. A `hang` request is recorded and never answered: the shape
// of an ssh_exec stuck on a hung remote.
const STUB_SERVER_MODULE = [
  'import { appendFileSync } from "node:fs";',
  "export function createServer() {",
  "  let closed = false;",
  "  const cancelled = new Set();",
  "  return {",
  "    async connect(transport) {",
  '      appendFileSync(process.env.MARK, "connect\\n");',
  "      const prior = transport.onmessage;",
  "      transport.onmessage = (message, extra) => {",
  "        prior?.(message, extra);",
  '        if (message.method === "notifications/cancelled") {',
  "          if (message.params.requestId) cancelled.add(message.params.requestId);",
  "          return;",
  "        }",
  '        if (message.method === "hang" && message.id !== undefined) {',
  "          appendFileSync(process.env.MARK, 'request ' + message.id + '\\n');",
  "          return;",
  "        }",
  '        if (message.method !== "slow" || message.id === undefined) return;',
  "        appendFileSync(process.env.MARK, 'request ' + message.id + '\\n');",
  "        setTimeout(async () => {",
  "          if (closed || cancelled.has(message.id)) return;",
  "          appendFileSync(process.env.MARK, 'respond ' + message.id + '\\n');",
  '          await transport.send({ jsonrpc: "2.0", id: message.id, result: { ok: message.id } });',
  "        }, Number(process.env.SLOW_MS));",
  "      };",
  "      // What McpServer.connect does that matters here: it starts the",
  "      // transport, and starting the transport is what attaches to stdin.",
  "      await transport.start();",
  '      appendFileSync(process.env.MARK, "ready\\n");',
  "    },",
  '    async close() { closed = true; appendFileSync(process.env.MARK, "close\\n"); },',
  "  };",
  "}",
  "",
].join("\n");

interface ServerLayout {
  dir: string;
  entry: string;
  mark: string;
}

/** The EOF drain grace as src/index.ts spells it (5 minutes). */
const EOF_GRACE_SRC = "const EOF_DRAIN_GRACE_MS = 5 * 60_000;";

/**
 * @param graceMs replace EOF_DRAIN_GRACE_MS in the copy, so a test can let the
 *   grace timer fire without waiting the real five minutes. Test-only: the
 *   shipped source keeps its constant, and only this throwaway copy changes.
 */
/**
 * @param brokenServerModules every module src/index.ts loads besides
 *   ./version.js (the SDK's stdio transport, env, pool, server) throws at load,
 *   the way a runtime gap in ssh2's import-time crypto probing would.
 */
function makeServerLayout(opts: { graceMs?: number; brokenServerModules?: boolean } = {}): ServerLayout {
  const dir = mkLayout("ssh-mcp-index-");
  let src = readFileSync(INDEX_SRC, "utf8");

  // Rewrite each import, and fail loudly rather than silently testing an
  // unpatched copy if a specifier is ever renamed or reformatted.
  const broken = opts.brokenServerModules === true;
  const rewrites: Array<[string, string]> = [
    ['"./version.js"', '"./version.mjs"'],
    ['"@modelcontextprotocol/sdk/server/stdio.js"', broken ? '"./sdk-stdio.mjs"' : JSON.stringify(SDK_STDIO_URL)],
    ['"./env.js"', '"./env.mjs"'],
    ['"./pool.js"', '"./pool.mjs"'],
    ['"./server.js"', '"./server.mjs"'],
  ];
  if (opts.graceMs !== undefined) {
    rewrites.push([EOF_GRACE_SRC, `const EOF_DRAIN_GRACE_MS = ${opts.graceMs};`]);
  }
  for (const [from, to] of rewrites) {
    expect(src, `import ${from} not found in src/index.ts -- did it move?`).toContain(from);
    src = src.replace(from, to);
  }

  writeFileSync(join(dir, "index.mjs"), src);
  writeFileSync(join(dir, "version.mjs"), STUB_VERSION_MODULE);
  writeFileSync(join(dir, "env.mjs"), broken ? THROWING_MODULE : STUB_ENV);
  writeFileSync(join(dir, "pool.mjs"), broken ? THROWING_MODULE : STUB_POOL);
  writeFileSync(join(dir, "server.mjs"), broken ? THROWING_MODULE : STUB_SERVER_MODULE);
  if (broken) writeFileSync(join(dir, "sdk-stdio.mjs"), THROWING_MODULE);
  const mark = join(dir, "mark");
  writeFileSync(mark, "");
  return { dir, entry: join(dir, "index.mjs"), mark };
}

function serverEnv(layout: ServerLayout): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (typeof v === "string") env[k] = v;
  env.MARK = layout.mark;
  env.STUB_VERSION = STUB_VERSION;
  env.SLOW_MS = String(SLOW_MS);
  return env;
}

/** The steps the stubs recorded, in order. */
function steps(layout: ServerLayout): string[] {
  return readFileSync(layout.mark, "utf8").split("\n").filter(Boolean);
}

/** Run the server with stdin already at EOF (stdio "ignore" is /dev/null). */
function runServer(layout: ServerLayout, args: string[] = []) {
  const r = spawnSync(process.execPath, [layout.entry, ...args], {
    env: serverEnv(layout),
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

describe("server: --version answers before main() attaches a transport", () => {
  // The contract these pin, from src/index.ts's own header: a BARE version on
  // stdout, exit 0, and no transport. `brew test` greps that stdout, but it is
  // darwin-only and this repo has no CI, so on win32/linux nothing else catches
  // a break. (Reaching main() in a single-file binary would attach the transport
  // to an inherited stdin and hang rather than fail.)
  for (const flag of ["--version", "version"]) {
    it(`prints only the version and exits 0 for \`${flag}\``, () => {
      const layout = makeServerLayout();
      const r = runServer(layout, [flag]);
      expect(r.status).toBe(0);
      // Exactly the version and nothing else -- no banner, no trailing noise.
      expect(r.stdout).toBe(`${STUB_VERSION}\n`);
      expect(r.stderr).toBe("");
      // Nothing was constructed and no transport was connected: the exit sits
      // above main(), it is not a fast path through it.
      expect(steps(layout)).toEqual([]);
    });
  }

  it("answers even when every server module fails to load", () => {
    // `ssh-mcp --version` is how an install gets checked, so it must not depend
    // on the modules a broken install breaks. With them imported statically,
    // ESM evaluated them before the check ran and the throw below crashed it.
    const layout = makeServerLayout({ brokenServerModules: true });
    const r = runServer(layout, ["--version"]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe(`${STUB_VERSION}\n`);
    expect(r.stderr).toBe("");
  });

  it("still reports a server-module load failure when actually starting", () => {
    // The control: the same layout without --version reaches main(), whose
    // import() rejects into main().catch -- exit 1 and the error on stderr,
    // never a silent exit 0.
    const layout = makeServerLayout({ brokenServerModules: true });
    const r = runServer(layout);
    expect(r.status).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("ssh-mcp failed to start:");
    expect(r.stderr).toContain("HEAVY_MODULE_LOAD_FAILED");
  });

  it("only examines the FIRST user argument", () => {
    // Observed behaviour, and deliberate per the source note: argv[2] is the
    // first user arg in a single-file binary too. A --version anywhere later is just an
    // argument, so the server starts normally.
    const layout = makeServerLayout();
    const r = runServer(layout, ["serve", "--version"]);
    expect(r.stdout).not.toContain(STUB_VERSION);
    expect(steps(layout)).toContain("connect");
  });
});

describe("server: stdin EOF runs shutdown(), then the exit backstop", () => {
  // shutdown() (close, drain, kill), then the process.on("exit") backstop.
  const EOF_STEPS = ["connect", "ready", "close", "drain", "kill", "drain", "kill"];

  it("stays up while stdin is open, then exits 0 when the host closes it", async () => {
    const layout = makeServerLayout();
    const child = spawn(process.execPath, [layout.entry], {
      env: serverEnv(layout),
      stdio: ["pipe", "pipe", "pipe"],
    });
    let done = false;
    const exited = new Promise<number | null>((res) => {
      child.on("exit", (code) => {
        done = true;
        res(code);
      });
    });

    // Poll for the transport rather than sleeping a fixed window: on a loaded
    // machine the server's own startup can outlast any constant picked here,
    // and a flaky liveness check is worse than a slow one.
    const deadline = Date.now() + 10_000;
    while (!steps(layout).includes("ready") && !done && Date.now() < deadline) {
      await new Promise((res) => setTimeout(res, 25));
    }
    expect(steps(layout)).toEqual(["connect", "ready"]);
    // Still serving a beat later. If the server had exited on its own, the EOF
    // assertions below would prove nothing about EOF.
    await new Promise((res) => setTimeout(res, 250));
    expect(done, "server exited before stdin was closed").toBe(false);

    child.stdin.end();
    expect(await exited).toBe(0);

    // Pipe-close fires neither SIGINT nor SIGTERM, so src/index.ts hooks stdin
    // 'end' / 'close' to the same shutdown() SIGTERM runs: server.close(), then
    // drain + agent reap, then exit -- instead of lingering on ref'd pool sockets
    // until the idle TTL. shutdown() is guarded, so 'end' followed by 'close'
    // closes ONCE; the idempotent exit backstop then drains and reaps again.
    // An ssh-agent this process spawned itself gets reaped rather than leaked
    // once per session, silently and cumulatively, if this regresses.
    expect(steps(layout)).toEqual(EOF_STEPS);
  });

  // POSIX only: Node on Windows cannot deliver SIGHUP to another process.
  it.skipIf(process.platform === "win32")("SIGHUP runs the same shutdown() as SIGTERM", async () => {
    // The launcher forwards SIGHUP. Without a handler its default action kills
    // the server outright: no shutdown(), and no 'exit' backstop either, so a
    // self-started ssh-agent leaks.
    const layout = makeServerLayout();
    const child = spawn(process.execPath, [layout.entry], {
      env: serverEnv(layout),
      stdio: ["pipe", "pipe", "pipe"],
    });
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((res) => {
      child.on("exit", (code, signal) => res({ code, signal }));
    });
    const deadline = Date.now() + 10_000;
    while (!steps(layout).includes("ready") && Date.now() < deadline) {
      await new Promise((res) => setTimeout(res, 25));
    }
    expect(steps(layout)).toEqual(["connect", "ready"]);

    child.kill("SIGHUP");
    expect(await exited).toEqual({ code: 0, signal: null });
    expect(steps(layout)).toEqual(EOF_STEPS);
  });

  /** Spawn the server, write `lines` to stdin and close it at once (`printf ... | ssh-mcp`). */
  async function pipeAndClose(layout: ServerLayout, lines: object[], killAfterMs = 20_000) {
    const child = spawn(process.execPath, [layout.entry], {
      env: serverEnv(layout),
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    const started = Date.now();
    // A regression would hold the child for the whole drain grace (5 min) and
    // outlive the test; kill it well before that so a red run leaks nothing.
    const killer = setTimeout(() => child.kill(), killAfterMs);
    const code = await new Promise<number | null>((res) => {
      child.on("close", (c) => res(c));
      child.stdin.end(lines.map((l) => `${JSON.stringify(l)}\n`).join(""));
    }).finally(() => clearTimeout(killer));
    return { code, stdout, elapsed: Date.now() - started };
  }

  it("answers requests already received before shutting down on EOF", async () => {
    // A client that pipes its requests and closes stdin straight away. Running
    // shutdown() at EOF closed the server -- which aborts in-flight handlers and
    // drops their responses -- so the tools/call was never answered.
    const layout = makeServerLayout();
    const r = await pipeAndClose(layout, [
      { jsonrpc: "2.0", id: 1, method: "slow" },
      { jsonrpc: "2.0", id: 2, method: "slow" },
    ]);
    expect(r.code).toBe(0);
    const responses = r.stdout
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    expect(responses).toEqual([
      { jsonrpc: "2.0", id: 1, result: { ok: 1 } },
      { jsonrpc: "2.0", id: 2, result: { ok: 2 } },
    ]);
    // Both answered, THEN the normal shutdown sequence and exit backstop.
    expect(steps(layout)).toEqual([
      "connect",
      "ready",
      "request 1",
      "request 2",
      "respond 1",
      "respond 2",
      ...EOF_STEPS.slice(2),
    ]);
  });

  it("stops waiting for a request the client cancelled", async () => {
    // A cancelled request is never answered, so waiting for it would hold the
    // process for the whole drain grace window.
    const layout = makeServerLayout();
    const r = await pipeAndClose(layout, [
      { jsonrpc: "2.0", id: 7, method: "slow" },
      { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 7 } },
    ]);
    expect(r.code).toBe(0);
    expect(r.stdout).toBe("");
    expect(steps(layout)).toEqual(["connect", "ready", "request 7", ...EOF_STEPS.slice(2)]);
    expect(r.elapsed).toBeLessThan(10_000);
  });

  it("still answers request id 0 when the client sends a cancel with requestId 0", async () => {
    // JSON-RPC clients commonly number from 0. Protocol._oncancel ignores a
    // falsy requestId, so the SDK still answers id 0; the drain must keep
    // waiting for it too, or shutdown() closes the server and drops the answer.
    const layout = makeServerLayout();
    const r = await pipeAndClose(layout, [
      { jsonrpc: "2.0", id: 0, method: "slow" },
      { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 0 } },
    ]);
    expect(r.code).toBe(0);
    expect(r.stdout).toBe(`${JSON.stringify({ jsonrpc: "2.0", id: 0, result: { ok: 0 } })}\n`);
    expect(steps(layout)).toEqual(["connect", "ready", "request 0", "respond 0", ...EOF_STEPS.slice(2)]);
  });

  it("does not wait on client notifications or client-sent responses after EOF", async () => {
    // Only requests get answers. `notifications/initialized` (every handshake
    // sends it) and a client's answer to a server request (an id, no method)
    // must not be tracked, or a plain handshake followed by EOF would hold the
    // process for the whole drain grace.
    const layout = makeServerLayout();
    // A regression waits out the 5-minute grace, so pipeAndClose's 20s killer
    // ends it (code null); the bound matches the other EOF tests' headroom.
    const r = await pipeAndClose(layout, [
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 99, result: {} },
    ]);
    expect(r.code).toBe(0);
    expect(r.stdout).toBe("");
    expect(steps(layout)).toEqual(EOF_STEPS);
    expect(r.elapsed).toBeLessThan(10_000);
  });

  it("gives up on an unanswered request once the drain grace runs out", async () => {
    // A hung ssh_exec after the host closes the pipe: the grace timer must
    // clear the in-flight set and run shutdown(), or the process (and its
    // pooled sockets and self-started agent) lives forever. The copy's grace
    // is cut from 5 minutes to 300ms; the next line pins the real constant.
    // The 10s killer leaves startup headroom on a loaded box while still ending
    // a regression (which never exits on its own) well inside testTimeout.
    expect(readFileSync(INDEX_SRC, "utf8")).toContain(EOF_GRACE_SRC);
    const layout = makeServerLayout({ graceMs: 300 });
    const r = await pipeAndClose(layout, [{ jsonrpc: "2.0", id: 5, method: "hang" }], 10_000);
    expect(r.code).toBe(0);
    expect(r.stdout).toBe("");
    expect(steps(layout)).toEqual(["connect", "ready", "request 5", ...EOF_STEPS.slice(2)]);
    // Waited for the grace rather than shutting down at EOF.
    expect(r.elapsed).toBeGreaterThanOrEqual(300);
  });

  it("stays up after answering a request while stdin is still open", async () => {
    // A normal long-lived MCP session: the host keeps stdin open between
    // calls. Answering the first request must not trigger the EOF shutdown.
    const layout = makeServerLayout();
    const child = spawn(process.execPath, [layout.entry], {
      env: serverEnv(layout),
      stdio: ["pipe", "pipe", "pipe"],
    });
    const killer = setTimeout(() => child.kill(), 15_000);
    let done = false;
    const exited = new Promise<number | null>((res) => {
      child.on("close", (code) => {
        done = true;
        res(code);
      });
    });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    try {
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "slow" })}\n`);
      const deadline = Date.now() + 10_000;
      while (!stdout.includes("\n") && !done && Date.now() < deadline) {
        await new Promise((res) => setTimeout(res, 25));
      }
      expect(JSON.parse(stdout)).toEqual({ jsonrpc: "2.0", id: 3, result: { ok: 3 } });
      await new Promise((res) => setTimeout(res, 250));
      expect(done, "server exited after answering with stdin still open").toBe(false);
      expect(steps(layout)).toEqual(["connect", "ready", "request 3", "respond 3"]);

      child.stdin.end();
      expect(await exited).toBe(0);
      expect(steps(layout)).toEqual(["connect", "ready", "request 3", "respond 3", ...EOF_STEPS.slice(2)]);
    } finally {
      clearTimeout(killer);
      if (!done) child.kill();
    }
  });

  it("relies on SDK behaviour the real McpServer still has", async () => {
    // The drain tracks requests by setting transport.onmessage BEFORE connect()
    // and wrapping transport.send; the stub above only imitates the SDK. Pin
    // both assumptions against the real Protocol: it chains the prior
    // onmessage (calling it with every message), and answers through the
    // transport's own send. If an SDK upgrade breaks either, EOF would shut
    // down with requests unanswered (or never shut down until the grace).
    const { createServer } = await import("../server.js");
    const seen: unknown[] = [];
    const sent: unknown[] = [];
    const transport: {
      onmessage?: (m: unknown, extra?: unknown) => void;
      onclose?: () => void;
      onerror?: (e: Error) => void;
      start(): Promise<void>;
      close(): Promise<void>;
      send(m: unknown): Promise<void>;
    } = {
      async start() {},
      async close() {
        transport.onclose?.();
      },
      async send(m) {
        sent.push(m);
      },
    };
    transport.onmessage = (m) => {
      seen.push(m);
    };
    const server = createServer();
    // A minimal fake Transport; connect() only needs these members.
    await server.connect(transport as any);
    const ping = { jsonrpc: "2.0", id: 41, method: "ping" };
    transport.onmessage?.(ping);
    const deadline = Date.now() + 5_000;
    while (sent.length === 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
    expect(seen).toEqual([ping]);
    expect(sent).toEqual([{ jsonrpc: "2.0", id: 41, result: {} }]);
    await server.close();
  });

  it("reaps the agent even when stdin was never open", () => {
    // The `< /dev/null` shape: EOF before the transport even attaches.
    const layout = makeServerLayout();
    const r = runServer(layout);
    expect(r.status).toBe(0);
    expect(steps(layout)).toEqual(EOF_STEPS);
  });
});

// ---------------------------------------------------------------------------
// bin/ssh-mcp.mjs
// ---------------------------------------------------------------------------

const isWin = process.platform === "win32";
const OAM_EXE = isWin ? "oam.exe" : "oam";
const MARKER = "STUB_SERVER";
const STUB_DIST = `console.log(${JSON.stringify(MARKER)});\n`;

// Intercepts child_process.spawn inside the launcher's own process, recording
// the argv and stdio it built and standing in for the child so a test can choose
// how that child dies. A real oam cannot be fabricated here: the launcher
// refuses a .cmd/.bat on Windows by design, and a POSIX shell script cannot
// report an exit signal it never received. process.execPath -- launcher.test.ts's
// stand-in -- exits before it can be asked to exit any particular way.
//
// Patching the builtin from a --require preload is enough: Node builds the ESM
// facade for node:child_process on first import, which happens after preloads
// run, so the launcher's `import { spawn }` sees the replacement. execFileSync
// still RUNS every version probe for real, so an unrunnable fake still fails it
// -- except for the exact paths a test lists in FAKE_OAM_VERSIONS, whose
// `--version` it answers without running anything. That is the one way to get
// two binaries reporting DIFFERENT versions on every platform: a Windows oam
// must be a real .exe, and every runnable .exe this suite can plant is a link to
// the same node.exe, which always ties.
//
// The launcher accepts only oam's own banner ("oam x.y.z"), and a runnable fake
// is really Node, which prints "v22.x.y". So when FAKE_NODE_AS_OAM is set, a
// probe that ran and answered with Node's version is rewritten to
// "oam <FAKE_NODE_AS_OAM>". runLauncher sets it whenever the spy is loaded,
// unless a test opts out to see the real banner check refuse Node.
//
// A piped spawn (the launcher's handoff from an oam host) gets real streams to
// pipe into and out of, and the stand-in emits 'close' after 'exit', because a
// piped launcher waits for 'close' so the child's last output is copied out.
const SPAWN_SPY = [
  'const cp = require("node:child_process");',
  'const { EventEmitter } = require("node:events");',
  'const { appendFileSync } = require("node:fs");',
  'const { PassThrough } = require("node:stream");',
  "cp.spawn = (cmd, args, opts) => {",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: SOURCE TEXT for a preload stub, not a string this file evaluates -- the placeholder must reach that file verbatim.
  "  appendFileSync(process.env.SPAWN_LOG, `${JSON.stringify({ cmd, args, stdio: opts && opts.stdio })}\\n`);",
  "  const child = new EventEmitter();",
  "  child.kill = () => true;",
  "  if (Array.isArray(opts && opts.stdio)) {",
  "    child.stdin = new PassThrough();",
  "    child.stdout = new PassThrough();",
  "    child.stderr = new PassThrough();",
  "  }",
  "  setImmediate(() => {",
  '    child.emit("spawn");',
  "    setImmediate(() => {",
  "      const sig = process.env.FAKE_SIGNAL || null;",
  '      const code = sig ? null : Number(process.env.FAKE_CODE ?? "0");',
  '      child.emit("exit", code, sig);',
  '      child.emit("close", code, sig);',
  "    });",
  "  });",
  "  return child;",
  "};",
  'const fakeVersions = JSON.parse(process.env.FAKE_OAM_VERSIONS || "{}");',
  "const realExecFileSync = cp.execFileSync;",
  "cp.execFileSync = function (file, args, opts) {",
  '  const probe = Array.isArray(args) && args[0] === "--version";',
  "  if (probe && Object.hasOwn(fakeVersions, file)) {",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: SOURCE TEXT for a preload stub, not a string this file evaluates -- the placeholder must reach that file verbatim.
  "    return `oam ${fakeVersions[file]}\\n`;",
  "  }",
  "  const out = realExecFileSync.call(this, file, args, opts);",
  "  if (probe && process.env.FAKE_NODE_AS_OAM && /^v\\d+\\.\\d+\\.\\d+/.test(String(out).trim())) {",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: SOURCE TEXT for a preload stub, not a string this file evaluates -- the placeholder must reach that file verbatim.
  "    return `oam ${process.env.FAKE_NODE_AS_OAM}\\n`;",
  "  }",
  "  return out;",
  "};",
  "",
].join("\n");

interface LauncherLayout {
  dir: string;
  entry: string;
  serverEntry: string;
  home: string;
  localAppData: string;
  spy: string;
  spawnLog: string;
}

function makeLauncherLayout(): LauncherLayout {
  const dir = mkLayout("ssh-mcp-cli-");
  mkdirSync(join(dir, "bin"));
  mkdirSync(join(dir, "dist"));
  mkdirSync(join(dir, "home"));
  mkdirSync(join(dir, "localappdata"));
  writeFileSync(join(dir, "bin", "ssh-mcp.mjs"), readFileSync(LAUNCHER_SRC, "utf8"));
  writeFileSync(join(dir, "dist", "index.js"), STUB_DIST);
  writeFileSync(join(dir, "spy.cjs"), SPAWN_SPY);
  const spawnLog = join(dir, "spawn.log");
  writeFileSync(spawnLog, "");
  return {
    dir,
    entry: join(dir, "bin", "ssh-mcp.mjs"),
    serverEntry: join(dir, "dist", "index.js"),
    home: join(dir, "home"),
    localAppData: join(dir, "localappdata"),
    spy: join(dir, "spy.cjs"),
    spawnLog,
  };
}

/**
 * Plant an UNRUNNABLE oam install and return its path. Empty: it exists, so
 * discovery finds it, but its version probe fails.
 */
function plantOam(dir: string): string {
  mkdirSync(dir, { recursive: true });
  const p = join(dir, OAM_EXE);
  writeFileSync(p, "");
  return p;
}

/**
 * Plant a RUNNABLE oam install and return its path: a hard link to the Node
 * running this suite. Its `--version` really runs; the spy then rewrites Node's
 * "v22.x.y" to "oam 0.23.1" (FAKE_NODE_AS_OAM), which clears the floor. Copied
 * when a link cannot be made (another volume, or a hardlink-protected file).
 * Two of these are the same version, which is exactly a tie. The spy stands in
 * for the spawn, so the link is only ever asked for its version.
 */
function plantRunnableOam(dir: string): string {
  mkdirSync(dir, { recursive: true });
  const p = join(dir, OAM_EXE);
  try {
    linkSync(process.execPath, p);
  } catch {
    copyFileSync(process.execPath, p);
    chmodSync(p, 0o755);
  }
  return p;
}

interface LauncherOpts {
  mode?: "auto" | "oam" | "node";
  pathDirs?: string[];
  oamBin?: string;
  args?: string[];
  spy?: boolean;
  fakeCode?: string;
  fakeSignal?: string;
  /** Pose as this oam version via a `process.versions.oam` preload. */
  hostOam?: string;
  /** path -> the version the spy answers for that exact path's `--version`. */
  fakeVersions?: Record<string, string>;
  /**
   * The oam version the spy reports for a probe that ran and printed Node's
   * version (see SPAWN_SPY). Defaults to the floor whenever the spy is loaded;
   * null leaves Node's real "v22.x.y" for the launcher to refuse.
   */
  nodeAsOam?: string | null;
}

function runLauncher(layout: LauncherLayout, opts: LauncherOpts = {}) {
  // Built from scratch, not spread: the real PATH has a working oam on a
  // developer box, and on Windows a spread can leave `Path` and `PATH` both set
  // with different values.
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v !== "string") continue;
    if (
      // oam_install_dir too: discovery searches $OAM_INSTALL_DIR FIRST, so a real
      // oam the developer pointed it at would win a tie over the planted ones.
      /^(path|oam_bin|oam_install_dir|ssh_mcp_runtime|userprofile|home|localappdata|spawn_log|fake_code|fake_signal|fake_oam_versions|fake_node_as_oam)$/i.test(
        k,
      )
    ) {
      continue;
    }
    env[k] = v;
  }
  env.PATH = (opts.pathDirs ?? []).join(delimiter);
  env.SSH_MCP_RUNTIME = opts.mode ?? "auto";
  // Point every "installed oam" location inside the layout, so discovery cannot
  // reach a real oam installed on this machine.
  env.USERPROFILE = layout.home;
  env.HOME = layout.home;
  env.LOCALAPPDATA = layout.localAppData;
  env.SPAWN_LOG = layout.spawnLog;
  if (opts.oamBin) env.OAM_BIN = opts.oamBin;
  if (opts.fakeCode !== undefined) env.FAKE_CODE = opts.fakeCode;
  if (opts.fakeSignal) env.FAKE_SIGNAL = opts.fakeSignal;
  if (opts.fakeVersions) env.FAKE_OAM_VERSIONS = JSON.stringify(opts.fakeVersions);
  const nodeAsOam = opts.nodeAsOam === undefined ? (opts.spy ? "0.23.1" : null) : opts.nodeAsOam;
  if (nodeAsOam) env.FAKE_NODE_AS_OAM = nodeAsOam;

  const nodeArgs = opts.spy ? ["--require", layout.spy] : [];
  if (opts.hostOam !== undefined) {
    nodeArgs.push(
      "--import",
      `data:text/javascript,${encodeURIComponent(
        `Object.defineProperty(process.versions, "oam", { value: ${JSON.stringify(opts.hostOam)}, enumerable: true });`,
      )}`,
    );
  }
  const r = spawnSync(process.execPath, [...nodeArgs, layout.entry, ...(opts.args ?? [])], {
    env,
    encoding: "utf8",
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/** Every spawn the launcher made, in order. */
function spawnLog(layout: LauncherLayout): { cmd: string; args: string[]; stdio: string | string[] }[] {
  return readFileSync(layout.spawnLog, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

/** The one spawn the launcher made. */
function spawnedWith(layout: LauncherLayout): { cmd: string; args: string[]; stdio: string | string[] } {
  const calls = spawnLog(layout);
  expect(calls, "expected the launcher to spawn exactly one child").toHaveLength(1);
  return calls[0];
}

/** How many times `needle` occurs in `haystack`. */
function occurrences(haystack: string, needle: string): number {
  return haystack.split(needle).length - 1;
}

describe("launcher: every oam found is asked, and the newest wins", () => {
  // Discovery used to stop at the FIRST binary that existed -- installed
  // locations before PATH -- and only then check its version, so a stale or
  // broken copy early in the search order hid a working one later.
  //
  // Runnable fakes are hard links to the Node running this suite, so every
  // runnable candidate reports the same version: a tie, which search order
  // breaks. Which one won is read off the spy's spawn log. Unrunnable fakes are
  // empty files; in `oam` mode the failure NAMES every one of them.
  it("uses a runnable oam on PATH past an unrunnable one installed earlier", () => {
    const layout = makeLauncherLayout();
    const installed = plantOam(join(layout.home, ".oam", "bin"));
    const onPath = plantRunnableOam(join(layout.dir, "pathdir"));

    const r = runLauncher(layout, { mode: "oam", pathDirs: [join(layout.dir, "pathdir")], spy: true });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnedWith(layout).cmd).toBe(onPath);
    expect(spawnedWith(layout).cmd).not.toBe(installed);
  });

  it("keeps an OAM_INSTALL_DIR in the suite's own environment away from the launcher", () => {
    // runLauncher builds the child env from process.env. OAM_INSTALL_DIR is
    // searched before every other location, so one set on the developer's box
    // pointing at a real oam at the floor won the tie and broke the cases here.
    const layout = makeLauncherLayout();
    const outside = plantRunnableOam(join(layout.dir, "real-install"));
    const onPath = plantRunnableOam(join(layout.dir, "pathdir"));
    const saved = process.env.OAM_INSTALL_DIR;
    process.env.OAM_INSTALL_DIR = dirname(outside);
    try {
      const r = runLauncher(layout, { mode: "oam", pathDirs: [join(layout.dir, "pathdir")], spy: true });
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(spawnedWith(layout).cmd).toBe(onPath);
    } finally {
      if (saved === undefined) delete process.env.OAM_INSTALL_DIR;
      else process.env.OAM_INSTALL_DIR = saved;
    }
  });

  it("uses the newest usable oam, not the first usable one found", () => {
    // Every candidate here is USABLE, and the first one found (installed, at the
    // floor) is not the newest. A launcher that took the first binary clearing
    // the floor would spawn it; the pickNewest() unit test cannot see that,
    // because it never runs chooseOam(). The spy answers each `--version`.
    const layout = makeLauncherLayout();
    const installed = plantOam(join(layout.home, ".oam", "bin"));
    const newest = plantOam(join(layout.dir, "path-newest"));
    const middle = plantOam(join(layout.dir, "path-middle"));
    const pathDirs = [join(layout.dir, "path-newest"), join(layout.dir, "path-middle")];
    // A shim on PATH too, on Windows: with a usable oam chosen, nothing degraded,
    // so neither the shim nor the older binaries passed over are named.
    if (isWin) writeFileSync(join(layout.dir, "path-middle", "oam.cmd"), "@echo off\r\n");

    // `oam` here for symmetry with the other discovery cases; `auto` discovers
    // the same way now that AUTO_PREFERS_OAM is true again.
    const r = runLauncher(layout, {
      mode: "oam",
      pathDirs,
      spy: true,
      fakeVersions: { [installed]: "0.23.1", [newest]: "0.23.3", [middle]: "0.23.2" },
    });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnedWith(layout).cmd).toBe(newest);
    expect(r.stderr).toBe("");
  });

  it("auto spawns the usable one too, now that the default prefers oam", () => {
    // Usable oams installed and on PATH, and no OAM_BIN. The shipped `auto`
    // probes and spawns them, as it did before the Node-only release line. The
    // INSTALLED copy wins the tie: installed locations are searched first, and
    // both fakes report the same version.
    const layout = makeLauncherLayout();
    const installed = plantRunnableOam(join(layout.home, ".oam", "bin"));
    plantRunnableOam(join(layout.dir, "pathdir"));

    const r = runLauncher(layout, { mode: "auto", pathDirs: [join(layout.dir, "pathdir")], spy: true });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnLog(layout), "auto must spawn the usable oam").toHaveLength(1);
    expect(spawnedWith(layout).cmd).toBe(installed);
    expect(r.stdout).not.toContain(MARKER);
    expect(r.stderr).toBe("");
  });

  it("an installed oam wins a tie with one on PATH", () => {
    // Deliberate ordering, per the source: someone who develops oam itself has
    // oam/target/release on PATH, and cargo replaces that binary underneath
    // running processes. The installed copy is what a normal user actually has.
    const layout = makeLauncherLayout();
    const installed = plantRunnableOam(join(layout.home, ".oam", "bin"));
    plantRunnableOam(join(layout.dir, "pathdir"));

    const r = runLauncher(layout, { mode: "oam", pathDirs: [join(layout.dir, "pathdir")], spy: true });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnedWith(layout).cmd).toBe(installed);
  });

  it("still finds the PATH copy when nothing is installed", () => {
    // The control. Without it, a launcher that had stopped scanning PATH
    // altogether would pass the test above.
    const layout = makeLauncherLayout();
    const onPath = plantRunnableOam(join(layout.dir, "pathdir"));

    const r = runLauncher(layout, { mode: "oam", pathDirs: [join(layout.dir, "pathdir")], spy: true });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnedWith(layout).cmd).toBe(onPath);
  });

  it.skipIf(!isWin)("%LOCALAPPDATA%\\oam\\bin wins a tie with ~/.oam/bin on Windows", () => {
    // The Windows installer's default location. Checking only the documented
    // ~/.oam/bin silently misses a real install.
    const layout = makeLauncherLayout();
    const appData = plantRunnableOam(join(layout.localAppData, "oam", "bin"));
    plantRunnableOam(join(layout.home, ".oam", "bin"));

    const r = runLauncher(layout, { mode: "oam", spy: true });
    expect(r.status, JSON.stringify(r)).toBe(0);
    expect(spawnedWith(layout).cmd).toBe(appData);
  });

  it("passes over a runnable binary that answers with Node's version, not oam's banner", () => {
    // The same runnable fake the tie cases above spawn, with the spy's rewrite
    // switched off: it runs and prints "v22.x.y", which the old probe read as a
    // version well above the floor and spawned as `<node> run ...`.
    const layout = makeLauncherLayout();
    const onPath = plantRunnableOam(join(layout.dir, "pathdir"));

    const r = runLauncher(layout, {
      mode: "oam",
      pathDirs: [join(layout.dir, "pathdir")],
      spy: true,
      nodeAsOam: null,
    });
    expect(r.status, JSON.stringify(r)).toBe(1);
    expect(spawnLog(layout), "not oam, so nothing may be spawned").toEqual([]);
    expect(r.stderr).toContain(`${onPath} could not be run, or did not report a version this launcher understands`);
  });

  it("names every unusable oam it found, each one once", () => {
    // Two distinct binaries, and one of them reachable twice through PATH --
    // on Windows the second time in a different case, which is the same file.
    const layout = makeLauncherLayout();
    const installed = plantOam(join(layout.home, ".oam", "bin"));
    const pathDir = join(layout.dir, "pathdir");
    const onPath = plantOam(pathDir);
    const pathDirs = [pathDir, isWin ? pathDir.toUpperCase() : pathDir];

    const r = runLauncher(layout, { mode: "oam", pathDirs, spy: true });
    expect(r.status).toBe(1);
    expect(spawnLog(layout), "nothing usable, so nothing may be spawned").toEqual([]);
    expect(occurrences(r.stderr, installed), r.stderr).toBe(1);
    expect(occurrences(r.stderr.toLowerCase(), onPath.toLowerCase()), r.stderr).toBe(1);
  });
});

describe("launcher: the argv handed to oam", () => {
  // process.execPath passes the version gate: its probe really runs, and the
  // spy reports it as oam at the floor (FAKE_NODE_AS_OAM) and replaces the spawn.
  it("passes `run <server> --` and forwards host args after the separator", () => {
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true, args: ["--version", "extra"] });

    const call = spawnedWith(layout);
    expect(call.cmd).toBe(process.execPath);
    // The `--` is load-bearing: without it oam would read `--version` as one of
    // its own flags and `ssh-mcp --version` would never reach the server on the
    // oam path.
    expect(call.args).toEqual(["run", layout.serverEntry, "--", "--version", "extra"]);
    // inherit keeps the SAME fds, so MCP's newline-delimited JSON framing and
    // the host's stdin-close both survive the hop.
    expect(call.stdio).toBe("inherit");
    // oam was spawned, so the in-process fallback did not also run.
    expect(r.stdout).not.toContain(MARKER);
  });

  it("keeps the separator even with no host args", () => {
    const layout = makeLauncherLayout();
    runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true });
    expect(spawnedWith(layout).args).toEqual(["run", layout.serverEntry, "--"]);
  });

  it("pipes stdio when handing off from an oam host below the floor", () => {
    // An old oam treats `stdio: 'inherit'` as `'pipe'`, so an inherited handoff
    // connects the child to pipes nobody reads and the MCP handshake never
    // answers. From an oam host the launcher must pipe the streams itself.
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true, hostOam: "0.9.0" });
    const call = spawnedWith(layout);
    expect(call.cmd).toBe(process.execPath);
    expect(call.args).toEqual(["run", layout.serverEntry, "--"]);
    expect(call.stdio).toEqual(["pipe", "pipe", "pipe"]);
    expect(r.stdout).not.toContain(MARKER);
    expect(r.status, JSON.stringify(r)).toBe(0);
  });

  it("pipes stdio when handing SSH_MCP_RUNTIME=node off to Node from an oam host", () => {
    const layout = makeLauncherLayout();
    const nodeDir = join(layout.dir, "nodedir");
    mkdirSync(nodeDir);
    const node = join(nodeDir, isWin ? "node.exe" : "node");
    // Only has to EXIST: Node on PATH is found by stat, and the spy runs nothing.
    writeFileSync(node, "");
    const r = runLauncher(layout, { mode: "node", pathDirs: [nodeDir], spy: true, hostOam: "0.23.1", args: ["x"] });
    const call = spawnedWith(layout);
    expect(call.cmd).toBe(node);
    // Node takes the entry directly: no `run`, no separator.
    expect(call.args).toEqual([layout.serverEntry, "x"]);
    expect(call.stdio).toEqual(["pipe", "pipe", "pipe"]);
    expect(r.status, JSON.stringify(r)).toBe(0);
  });
});

describe("launcher: the child's exit status is mirrored", () => {
  // An MCP host reads this status to decide whether to restart the server, so
  // collapsing a failure into 0 makes a crash-looping server look healthy.
  it("returns the child's own non-zero code", () => {
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true, fakeCode: "3" });
    expect(r.status).toBe(3);
  });

  it("returns 0 when the child exits cleanly", () => {
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true, fakeCode: "0" });
    expect(r.status).toBe(0);
  });

  it("turns a signal death into the conventional 128+n", () => {
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, { mode: "oam", oamBin: process.execPath, spy: true, fakeSignal: "SIGTERM" });
    expect(r.status).toBe(143); // 128 + SIGTERM(15)
  });

  it("returns the child's code from a piped handoff too", () => {
    // Piped, the launcher mirrors on 'close' rather than 'exit'.
    const layout = makeLauncherLayout();
    const r = runLauncher(layout, {
      mode: "oam",
      oamBin: process.execPath,
      spy: true,
      hostOam: "0.9.0",
      fakeCode: "3",
    });
    expect(r.status).toBe(3);
  });
});
