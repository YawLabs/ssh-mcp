import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// An MSYS-root path `ssh -G` prints (`/etc/ssh/ssh_known_hosts`) is mapped by the
// cygpath of the SAME install as the ssh that printed it.
//
// It used to run whichever `cygpath` came first on PATH. With two installs -- MSYS2 at
// C:/msys64/usr/bin ahead of Git for Windows' ssh, or scoop git vs Program Files git --
// that cygpath answered under ITS root, so the global known_hosts file the real ssh
// reads was silently skipped, or an unrelated file was read in its place.
//
// Hermetic: each fake install is a temp dir laid out as <root>/usr/bin with an empty
// ssh.exe / msys-2.0.dll / cygpath.exe (only existence is checked), and every cygpath
// spawn is answered at the node:child_process boundary by a stand-in that prints
// `<its own root><path>` -- resolving a bare `cygpath` through PATH the way the OS
// would, so the old code is measurable here too. Win32 only: the answers are drive
// paths, and the mapping exists only for MSYS ssh on Windows.
// ---------------------------------------------------------------------------

const state = vi.hoisted(() => ({ cygpathCalls: [] as string[] }));

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const { existsSync } = await import("node:fs");
  const path = await import("node:path");
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fail = () => Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" });
  // A cygpath stand-in: `<root>/usr/bin/cygpath.exe -m -- /etc/x` prints `<root>/etc/x`.
  const answer = (exe: string, args: string[]) => {
    state.cygpathCalls.push(exe);
    const root = path.dirname(path.dirname(path.dirname(exe))).replaceAll("\\", "/");
    return `${root}${args[args.length - 1]}\n`;
  };
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      if (cmd === "cygpath") {
        // The OS's PATH lookup for a bare name.
        for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
          const exe = path.join(dir, "cygpath.exe");
          if (dir && existsSync(exe)) return answer(exe, args);
        }
        throw fail();
      }
      if (/[\\/]cygpath\.exe$/i.test(cmd)) {
        if (!existsSync(cmd)) throw fail();
        return answer(cmd, args);
      }
      throw fail();
    },
  });
});

const { knownHostsFilePath, knownHostsFilesFromSshGAsync, windowsSshPath } = await import("../diagnose.js");

const base = mkdtempSync(join(tmpdir(), "ssh-mcp-msysroot-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));

/** A fake MSYS install: <root>/usr/bin holding the named files. Returns root and bin. */
function install(name: string, files: string[]): { root: string; bin: string } {
  const root = join(base, name);
  const bin = join(root, "usr", "bin");
  mkdirSync(bin, { recursive: true });
  for (const f of files) writeFileSync(join(bin, f), "");
  return { root, bin };
}
const fwd = (p: string) => p.replaceAll("\\", "/");

// The memo is per process; a distinct path per case keeps the cases independent.
let n = 0;
const etcPath = () => `/etc/ssh/ssh_known_hosts_case${++n}`;

afterEach(() => {
  vi.unstubAllEnvs();
  state.cygpathCalls = [];
});

describe.skipIf(process.platform !== "win32")("MSYS-root known_hosts paths use the ssh's own install", () => {
  // Install A: a cygpath only (MSYS2 ahead on PATH). Install B: the ssh ssh -G ran.
  const a = install("a-msys2", ["cygpath.exe", "msys-2.0.dll"]);
  const b = install("b-git", ["ssh.exe", "msys-2.0.dll", "cygpath.exe"]);

  it("maps under the ssh's install, not the first cygpath on PATH (sync)", () => {
    vi.stubEnv("PATH", [a.bin, b.bin].join(delimiter));
    const p = etcPath();
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(b.root)}${p}`);
    expect(state.cygpathCalls.map((c) => dirname(c))).toEqual([b.bin]);
  });

  it("maps under the ssh's install on the async warm path too", async () => {
    vi.stubEnv("PATH", [a.bin, b.bin].join(delimiter));
    const p = etcPath();
    const files = await knownHostsFilesFromSshGAsync({ globalknownhostsfile: p, userknownhostsfile: "none" }, "win32");
    expect(files.global).toEqual([{ path: `${fwd(b.root)}${p}`, global: true }]);
    // Warmed: the sync parse after it spawned nothing more.
    expect(state.cygpathCalls).toEqual([join(b.bin, "cygpath.exe")]);
  });

  it("no cygpath beside the ssh: the root is derived from the ssh's location", () => {
    const c = install("c-nocygpath", ["ssh.exe", "msys-2.0.dll"]);
    vi.stubEnv("PATH", [a.bin, c.bin].join(delimiter));
    const p = etcPath();
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(c.root)}${p}`);
    expect(state.cygpathCalls).toEqual([]);
  });

  it("a Cygwin-style <root>/bin layout derives <root>", () => {
    const root = join(base, "d-cygwin");
    const bin = join(root, "bin");
    mkdirSync(bin, { recursive: true });
    for (const f of ["ssh.exe", "cygwin1.dll"]) writeFileSync(join(bin, f), "");
    vi.stubEnv("PATH", [a.bin, bin].join(delimiter));
    const p = etcPath();
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(root)}${p}`);
  });

  it("nothing resolvable: the path stays as printed (skipped), never another install's answer", () => {
    // A Win32-OpenSSH-shaped ssh (no MSYS runtime) first, A's cygpath ahead of it.
    const w = install("w-win32", ["ssh.exe"]);
    vi.stubEnv("PATH", [a.bin, w.bin].join(delimiter));
    const p = etcPath();
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(p);
    // No ssh at all.
    vi.stubEnv("PATH", a.bin);
    const q = etcPath();
    expect(knownHostsFilePath(q, "win32", "C:/home", true)).toBe(q);
    // An MSYS ssh with no cygpath and no recognizable root layout.
    const odd = join(base, "e-odd", "tools");
    mkdirSync(odd, { recursive: true });
    for (const f of ["ssh.exe", "msys-2.0.dll"]) writeFileSync(join(odd, f), "");
    vi.stubEnv("PATH", [a.bin, odd].join(delimiter));
    const r = etcPath();
    expect(knownHostsFilePath(r, "win32", "C:/home", true)).toBe(r);
    expect(state.cygpathCalls).toEqual([]);
  });

  it("the memo is keyed per ssh binary", () => {
    const f = install("f-other", ["ssh.exe", "msys-2.0.dll", "cygpath.exe"]);
    const p = etcPath();
    vi.stubEnv("PATH", b.bin);
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(b.root)}${p}`);
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(b.root)}${p}`);
    vi.stubEnv("PATH", f.bin);
    expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(f.root)}${p}`);
    // One spawn per (ssh, path): the repeat under B was a memo hit.
    expect(state.cygpathCalls).toEqual([join(b.bin, "cygpath.exe"), join(f.bin, "cygpath.exe")]);
  });

  it("concurrent warms of one (ssh, path) share a single cygpath spawn", async () => {
    vi.stubEnv("PATH", [a.bin, b.bin].join(delimiter));
    const p = etcPath();
    const sshG = { globalknownhostsfile: p, userknownhostsfile: "none" };
    const [x, y] = await Promise.all([
      knownHostsFilesFromSshGAsync(sshG, "win32"),
      knownHostsFilesFromSshGAsync(sshG, "win32"),
    ]);
    expect(x.global).toEqual([{ path: `${fwd(b.root)}${p}`, global: true }]);
    expect(y.global).toEqual(x.global);
    expect(state.cygpathCalls).toEqual([join(b.bin, "cygpath.exe")]);
  });

  // libuv (what Node's spawn uses) strips the quotes off a quoted PATH entry, so the ssh
  // a quoted dir holds is the one ssh -G ran. A plain split missed it and fell through
  // to the next install's ssh -- whose root then mapped a file the real ssh never read.
  it("a quoted PATH entry is searched like the spawn searches it", () => {
    const g = install("g-quoted", ["ssh.exe", "msys-2.0.dll", "cygpath.exe"]);
    for (const q of ['"', "'"]) {
      vi.stubEnv("PATH", [`${q}${g.bin}${q}`, b.bin].join(";"));
      const p = etcPath();
      expect(knownHostsFilePath(p, "win32", "C:/home", true)).toBe(`${fwd(g.root)}${p}`);
    }
    expect(windowsSshPath({ PATH: [`"${g.bin}"`, b.bin].join(";") })).toBe(join(g.bin, "ssh.exe"));
  });

  it("a quoted PATH entry may hold a ';' and an unclosed quote runs to the end", () => {
    const h = install("h;semi", ["ssh.exe", "msys-2.0.dll"]);
    expect(windowsSshPath({ PATH: [`"${h.bin}"`, b.bin].join(";") })).toBe(join(h.bin, "ssh.exe"));
    expect(windowsSshPath({ PATH: `"${b.bin}` })).toBe(join(b.bin, "ssh.exe"));
    // Empty and bare-quote entries are skipped, not read as the cwd.
    expect(windowsSshPath({ PATH: `;"";'';${b.bin}` })).toBe(join(b.bin, "ssh.exe"));
  });

  it("ssh.com wins over ssh.exe in one dir, as libuv tries .com first", () => {
    const k = install("k-com", ["ssh.com", "ssh.exe", "msys-2.0.dll"]);
    expect(windowsSshPath({ PATH: k.bin })).toBe(join(k.bin, "ssh.com"));
    const only = install("l-comonly", ["ssh.com", "msys-2.0.dll"]);
    expect(windowsSshPath({ PATH: [only.bin, b.bin].join(";") })).toBe(join(only.bin, "ssh.com"));
  });

  // libuv skips a DIRECTORY named ssh.exe and runs the next real file (probed).
  it("a directory named ssh.exe is passed over, as the spawn passes over it", () => {
    const d = install("m-dirnamed", []);
    mkdirSync(join(d.bin, "ssh.exe"));
    expect(windowsSshPath({ PATH: [d.bin, b.bin].join(";") })).toBe(join(b.bin, "ssh.exe"));
  });
});
