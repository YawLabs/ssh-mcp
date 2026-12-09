import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// PATH lookup in bin/ssh-mcp.mjs: Windows quoted entries, and a stale Node on
// PATH. Same two techniques as launcher.test.ts -- evaluate a helper straight
// from the launcher's source text, and execute a copy of the real launcher
// against a throwaway layout -- kept in a file of their own.

const HERE = dirname(fileURLToPath(import.meta.url));
const LAUNCHER_SRC = join(resolve(HERE, "..", ".."), "bin", "ssh-mcp.mjs");
const isWin = process.platform === "win32";
const TIMEOUT_MS = 45_000;
const MARKER = "PATH_STUB_SERVER";

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/** Named declarations from the launcher source; a miss is a loud failure. */
function extract(patterns: RegExp[]): string {
  const source = readFileSync(LAUNCHER_SRC, "utf8");
  return patterns
    .map((pattern) => {
      const match = source.match(pattern);
      if (!match) throw new Error(`could not extract ${pattern} from bin/ssh-mcp.mjs -- renamed or reformatted?`);
      return match[0];
    })
    .join("\n");
}

const PATH_ENTRIES_DECL = /function pathEntries\(value, win\) \{[\s\S]*?\n\}/;

type PathEntries = (value: string, win: boolean) => string[];

function loadPathEntries(): PathEntries {
  return new Function(`${extract([PATH_ENTRIES_DECL])}\nreturn pathEntries;`)() as PathEntries;
}

// Every Windows expectation below was checked against libuv's search_path on
// Windows 11 (spawnSync("node") with that PATH and a real node.exe copied into
// the directory): the lookup Node's own spawns use.
describe("launcher: pathEntries() -- PATH parsed as libuv's search_path parses it", () => {
  const pathEntries = loadPathEntries();

  it("strips the quotes around a Windows entry", () => {
    expect(pathEntries('"C:\\Program Files\\nodejs";C:\\Windows', true)).toEqual([
      "C:\\Program Files\\nodejs",
      "C:\\Windows",
    ]);
    expect(pathEntries("'C:\\real dir';C:\\Windows", true)).toEqual(["C:\\real dir", "C:\\Windows"]);
  });

  it("keeps a quoted `;` inside the entry", () => {
    expect(pathEntries('"C:\\a;b";C:\\c', true)).toEqual(["C:\\a;b", "C:\\c"]);
  });

  it("runs an unbalanced OPENING quote to the end of PATH", () => {
    expect(pathEntries('C:\\x;"C:\\nope;C:\\y', true)).toEqual(["C:\\x", "C:\\nope;C:\\y"]);
  });

  it("never lets a stray trailing or mid-entry quote hide the entries after it", () => {
    expect(pathEntries('C:\\nope";C:\\real dir', true)).toEqual(["C:\\nope", "C:\\real dir"]);
    expect(pathEntries('C:\\no"pe;C:\\real dir', true)).toEqual(['C:\\no"pe', "C:\\real dir"]);
    expect(pathEntries('C:\\x\\";C:\\y', true)).toEqual(["C:\\x\\", "C:\\y"]);
  });

  it("strips only the leading quote when text follows the closing one", () => {
    expect(pathEntries('"C:\\a"x;C:\\b', true)).toEqual(['C:\\a"x', "C:\\b"]);
  });

  it("drops empty, blank and quote-only entries", () => {
    expect(pathEntries(';;"";" ";C:\\a;', true)).toEqual(["C:\\a"]);
    expect(pathEntries('"', true)).toEqual([]);
    expect(pathEntries("", true)).toEqual([]);
  });

  it("leaves a trailing backslash and an unexpanded %VAR% as written", () => {
    expect(pathEntries('"C:\\tools\\";%NOPE%\\bin', true)).toEqual(["C:\\tools\\", "%NOPE%\\bin"]);
  });

  it("splits POSIX PATH on `:`, keeping quotes and whitespace-only names", () => {
    expect(pathEntries('/usr/bin::"/opt/x": :/bin', false)).toEqual(["/usr/bin", '"/opt/x"', " ", "/bin"]);
  });
});

type FindNode = () => string | null;

/**
 * findNodeOnPath with its world injected: `exists` and `versions` are keyed by
 * the joined candidate path, and `versions` stands in for the real
 * `<node> --version` probe (nodeVersion).
 */
function loadFindNodeOnPath(opts: {
  path: string;
  win: boolean;
  exists: string[];
  versions: Record<string, number[] | null>;
}): { find: FindNode; probed: string[] } {
  const probed: string[] = [];
  const sep = opts.win ? "\\" : "/";
  const body = `${extract([
    /const NODE_MIN = \[[^\]]*\];/,
    /function atLeast\(v, min\) \{[\s\S]*?\n\}/,
    PATH_ENTRIES_DECL,
    /function findNodeOnPath\(\) \{[\s\S]*?\n\}/,
  ])}\nreturn findNodeOnPath;`;
  const find = new Function("process", "isWin", "existsSync", "join", "pathKey", "nodeVersion", body)(
    { env: { PATH: opts.path } },
    opts.win,
    (p: string) => opts.exists.includes(p),
    (dir: string, name: string) => `${dir}${sep}${name}`,
    (p: string) => p.toLowerCase(),
    (p: string) => {
      probed.push(p);
      return opts.versions[p] ?? null;
    },
  ) as FindNode;
  return { find, probed };
}

describe("launcher: findNodeOnPath() vets each candidate's version", () => {
  it("ships NODE_MIN matching package.json engines.node", () => {
    const pkg = JSON.parse(readFileSync(join(resolve(HERE, "..", ".."), "package.json"), "utf8"));
    const floor = /^>=\s*(\d+)/.exec(pkg.engines.node)?.[1];
    expect(extract([/const NODE_MIN = \[[^\]]*\];/])).toBe(`const NODE_MIN = [${floor}, 0, 0];`);
  });

  it("skips a stale Node earlier on PATH", () => {
    const { find } = loadFindNodeOnPath({
      path: "C:\\old;C:\\new",
      win: true,
      exists: ["C:\\old\\node.exe", "C:\\new\\node.exe"],
      versions: { "C:\\old\\node.exe": [12, 0, 0], "C:\\new\\node.exe": [22, 1, 0] },
    });
    expect(find()).toBe("C:\\new\\node.exe");
  });

  it("returns null when every Node reports a version below the floor", () => {
    const { find } = loadFindNodeOnPath({
      path: "/a:/b",
      win: false,
      exists: ["/a/node", "/b/node"],
      versions: { "/a/node": [12, 0, 0], "/b/node": [16, 20, 2] },
    });
    expect(find()).toBeNull();
  });

  it("accepts exactly the floor", () => {
    const { find } = loadFindNodeOnPath({
      path: "/a",
      win: false,
      exists: ["/a/node"],
      versions: { "/a/node": [18, 0, 0] },
    });
    expect(find()).toBe("/a/node");
  });

  it("keeps the floor at Node 18, which nothing the server loads rules out", () => {
    // A round once raised engines to >=20 because @hono/node-server, a dependency
    // of the MCP SDK, declares node >=20. But that package serves the SDK's HTTP
    // transports, and this server is stdio-only: a traced stdio session (initialize,
    // tools/list, tools/call) loads no module from it. Raising the floor for it
    // would drop Node 18 users for a package they never run. So: the floor is 18,
    // the ONLY runtime package in the lockfile asking for more is that one, and
    // nothing under src/ reaches the SDK's HTTP side. A new dependency that does
    // need a newer Node fails here and forces the decision to be made on purpose.
    const root = resolve(HERE, "..", "..");
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    expect(pkg.engines.node).toBe(">=18");
    const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
    const aboveFloor: string[] = [];
    for (const [path, entry] of Object.entries(
      lock.packages as Record<string, { dev?: boolean; engines?: { node?: string } }>,
    )) {
      if (!path || entry.dev) continue;
      const min = /^\s*>=?\s*(\d+)/.exec(entry.engines?.node ?? "")?.[1];
      if (min !== undefined && Number(min) > 18) aboveFloor.push(`${path} (${entry.engines?.node})`);
    }
    expect(aboveFloor.filter((p) => !p.startsWith("node_modules/@hono/node-server "))).toEqual([]);
    for (const file of readdirSync(join(root, "src")).filter((f) => f.endsWith(".ts"))) {
      const text = readFileSync(join(root, "src", file), "utf8");
      expect(text, `src/${file} imports an HTTP transport`).not.toMatch(
        /["']@modelcontextprotocol\/sdk\/server\/(?:streamableHttp|webStandardStreamableHttp|sse)(?:\.js)?["']|["'](?:@hono\/node-server|hono|express)["']/,
      );
    }
    const { find } = loadFindNodeOnPath({
      path: "/old:/new",
      win: false,
      exists: ["/old/node", "/new/node"],
      versions: { "/old/node": [16, 20, 2], "/new/node": [18, 0, 0] },
    });
    expect(find()).toBe("/new/node");
  });

  it("prefers any supported Node over an unreadable one, and falls back to the unreadable one alone", () => {
    const both = loadFindNodeOnPath({
      path: "/broken:/old:/good",
      win: false,
      exists: ["/broken/node", "/old/node", "/good/node"],
      versions: { "/broken/node": null, "/old/node": [12, 0, 0], "/good/node": [20, 0, 0] },
    });
    expect(both.find()).toBe("/good/node");

    const onlyBroken = loadFindNodeOnPath({
      path: "/old:/broken",
      win: false,
      exists: ["/old/node", "/broken/node"],
      versions: { "/old/node": [12, 0, 0], "/broken/node": null },
    });
    // Not proven stale, so it is spawned and its failure names it.
    expect(onlyBroken.find()).toBe("/broken/node");
  });

  it("finds node.exe through a quoted Windows entry and probes each path once", () => {
    const { find, probed } = loadFindNodeOnPath({
      path: '"C:\\Program Files\\nodejs";"C:\\Program Files\\nodejs"',
      win: true,
      exists: ["C:\\Program Files\\nodejs\\node.exe"],
      versions: { "C:\\Program Files\\nodejs\\node.exe": [22, 0, 0] },
    });
    expect(find()).toBe("C:\\Program Files\\nodejs\\node.exe");
    expect(probed).toEqual(["C:\\Program Files\\nodejs\\node.exe"]);
  });

  it("parses Node's own --version banner only", () => {
    const nodeBanner = new Function(
      `${extract([/function parseVersion\(text\) \{[\s\S]*?\n\}/, /function nodeBanner\(text\) \{[\s\S]*?\n\}/])}\nreturn nodeBanner;`,
    )() as (text: string) => number[] | null;
    expect(nodeBanner("v26.14.0\n")).toEqual([26, 14, 0]);
    expect(nodeBanner("v12.0.0")).toEqual([12, 0, 0]);
    expect(nodeBanner("oam 0.23.1\n")).toBeNull();
    expect(nodeBanner("")).toBeNull();
  });
});

// ---- execution: a copy of the real launcher, posing as an oam host -----------

function makeLayout(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-launcher-path-"));
  dirs.push(dir);
  mkdirSync(join(dir, "bin"));
  mkdirSync(join(dir, "dist"));
  mkdirSync(join(dir, "home"));
  writeFileSync(join(dir, "bin", "ssh-mcp.mjs"), readFileSync(LAUNCHER_SRC, "utf8"));
  // Reports WHICH node served, so a test can tell the stale one from the good one.
  writeFileSync(
    join(dir, "dist", "index.js"),
    `console.log(${JSON.stringify(MARKER)} + " " + JSON.stringify({ execPath: process.execPath }));\n`,
  );
  return dir;
}

/** A directory (its name has a space) holding a runnable node: a link or copy of this suite's Node. */
function nodeDir(layout: string, prefix: string): string {
  const dir = mkdtempSync(join(layout, `${prefix} `));
  const target = join(dir, isWin ? "node.exe" : "node");
  try {
    linkSync(process.execPath, target);
  } catch {
    copyFileSync(process.execPath, target);
    chmodSync(target, 0o755);
  }
  return dir;
}

/**
 * Run the launcher posing as a supported oam host under SSH_MCP_RUNTIME=node, so
 * it hands off to Node on PATH. `staleNode`, when given, makes that one binary
 * answer the launcher's `--version` probe with v12.0.0 (only the probe, in the
 * launcher process only).
 */
function runHandoff(layout: string, path: string, staleNode?: string) {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v !== "string") continue;
    if (/^(path|oam_bin|oam_install_dir|ssh_mcp_runtime|userprofile|home|localappdata)$/i.test(k)) continue;
    env[k] = v;
  }
  env.PATH = path;
  env.SSH_MCP_RUNTIME = "node";
  env.USERPROFILE = join(layout, "home");
  env.HOME = join(layout, "home");
  env.LOCALAPPDATA = join(layout, "home");
  const lines = ['Object.defineProperty(process.versions, "oam", { value: "0.23.1", enumerable: true });'];
  if (staleNode) {
    lines.push(
      'import staleCp from "node:child_process";',
      'import { syncBuiltinESMExports as staleSync } from "node:module";',
      "const staleReal = staleCp.execFileSync;",
      "staleCp.execFileSync = function (cmd, args, opts) {",
      `  if (String(cmd).toLowerCase() === ${JSON.stringify(staleNode.toLowerCase())} && args?.[0] === "--version") return "v12.0.0\\n";`,
      "  return staleReal.call(this, cmd, args, opts);",
      "};",
      "staleSync();",
    );
  }
  // Imports hoist, so the pose order inside the module does not matter.
  const source = lines.join("\n");
  const r = spawnSync(
    process.execPath,
    ["--import", `data:text/javascript,${encodeURIComponent(source)}`, join(layout, "bin", "ssh-mcp.mjs")],
    { env, encoding: "utf8" },
  );
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function servedBy(stdout: string): string {
  const line = stdout.split("\n").find((l) => l.startsWith(MARKER));
  expect(line, `expected the stub server to run; stdout was: ${JSON.stringify(stdout)}`).toBeTruthy();
  return JSON.parse((line as string).slice(MARKER.length + 1)).execPath;
}

describe("launcher: PATH lookup, end to end", () => {
  it.runIf(isWin)(
    'hands off to a node.exe found through a quoted PATH entry ("C:\\dir with space")',
    () => {
      const layout = makeLayout();
      const dir = nodeDir(layout, "quoted");
      const r = runHandoff(layout, `"${dir}"`);
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(servedBy(r.stdout).toLowerCase()).toBe(join(dir, "node.exe").toLowerCase());
    },
    TIMEOUT_MS,
  );

  it.runIf(isWin)(
    "a stray trailing or mid-entry quote does not hide the real entry after it",
    () => {
      const layout = makeLayout();
      const dir = nodeDir(layout, "real");
      for (const path of [`${layout}\\nope";${dir}`, `${layout}\\no"pe;${dir}`]) {
        const r = runHandoff(layout, path);
        expect(r.status, JSON.stringify(r)).toBe(0);
        expect(servedBy(r.stdout).toLowerCase()).toBe(join(dir, "node.exe").toLowerCase());
      }
    },
    TIMEOUT_MS,
  );

  it(
    "skips a stale Node earlier on PATH and hands off to the supported one",
    () => {
      const layout = makeLayout();
      const stale = nodeDir(layout, "stale");
      const good = nodeDir(layout, "good");
      const staleBin = join(stale, isWin ? "node.exe" : "node");
      const sep = isWin ? ";" : ":";
      const r = runHandoff(layout, `${stale}${sep}${good}`, staleBin);
      expect(r.status, JSON.stringify(r)).toBe(0);
      expect(servedBy(r.stdout).toLowerCase()).toBe(join(good, isWin ? "node.exe" : "node").toLowerCase());
    },
    TIMEOUT_MS,
  );

  it(
    "keeps the no-Node error when the only Node on PATH is stale",
    () => {
      const layout = makeLayout();
      const stale = nodeDir(layout, "stale");
      const r = runHandoff(layout, stale, join(stale, isWin ? "node.exe" : "node"));
      expect(r.status, JSON.stringify(r)).toBe(1);
      expect(r.stderr).toMatch(/no Node was found on PATH/);
      expect(r.stdout).not.toContain(MARKER);
    },
    TIMEOUT_MS,
  );
});
