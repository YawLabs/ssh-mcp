import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { asyncVerifier } from "./helpers/exec-file-from-sync.js";

// ---------------------------------------------------------------------------
// known_hosts lookups consult EVERY file OpenSSH reads, under the name it uses.
//
// The lookups used to run a bare `ssh-keygen -F <name>`, which reads ~/.ssh/known_hosts
// and nothing else, under the host / HostName only. OpenSSH (sshconnect.c
// check_host_key / get_hostfile_hostname_ipaddr) reads every UserKnownHostsFile
// (default ~/.ssh/known_hosts AND ~/.ssh/known_hosts2) and every GlobalKnownHostsFile
// (/etc/ssh/ssh_known_hosts{,2}; __PROGRAMDATA__\ssh\... on Win32-OpenSSH), and with
// HostKeyAlias set it looks the host up under the alias INSTEAD, bare whatever the port
// (`*hostfile_hostname = xstrdup(options.host_key_alias)`; hop-mismatch.test.ts holds
// the captured "Host key for pinned.alias.test has changed" line for port 56809).
//
// Real ssh-keygen against temp known_hosts files; only `ssh -G` (canned, naming the
// temp files), the probe and ssh-keyscan are faked. Nothing dials anything.
// ---------------------------------------------------------------------------

const state = vi.hoisted(() => ({
  /** `ssh -G <host>` output per host; a host not listed fails (no config). */
  sshG: {} as Record<string, string>,
  /** What the ssh probe prints (always a failure exit). */
  probe: "",
  /** The file a bare `ssh-keygen -F <name>` (no -f) is pointed at, instead of ~/.ssh/known_hosts. */
  implicitFile: "",
  /** ssh-keyscan's stdout. */
  keyscan: "",
  /** Files whose lookup fails the way an unreadable file does. */
  unreadable: new Set<string>(),
  calls: [] as Array<{ cmd: string; args: string[] }>,
  /** This test's temp dir: the only place a `-f` file may be for the real ssh-keygen. */
  dir: "",
}));

/** Whether `path` is inside this test's temp dir (slash- and, on Windows, case-blind). */
function inScratch(path: string): boolean {
  const norm = (s: string) => {
    const slashed = s.replace(/\\/g, "/");
    return process.platform === "win32" ? slashed.toLowerCase() : slashed;
  };
  return state.dir !== "" && norm(path).startsWith(`${norm(state.dir)}/`);
}

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fail = (text: string) =>
    Object.assign(new Error("Command failed"), { stdout: Buffer.from(""), stderr: Buffer.from(text) });
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: Record<string, unknown>) => {
      state.calls.push({ cmd, args });
      if (cmd === "ssh" && args[0] === "-G") {
        const host = args[args.length - 1];
        if (Object.hasOwn(state.sshG, host)) return state.sshG[host];
        throw fail("no -G");
      }
      if (cmd === "ssh") throw fail(state.probe);
      if (cmd === "ssh-keyscan") return state.keyscan;
      if (cmd === "ssh-keygen" && (args[0] === "-F" || args[0] === "-R")) {
        const f = args.indexOf("-f");
        if (f !== -1 && state.unreadable.has(args[f + 1])) {
          throw fail("do_known_hosts: hostkeys_foreach: Permission denied");
        }
        // Only the test's own temp files reach the real binary. Without a canned `ssh -G`
        // the files are defaultKnownHostsFiles() -- the developer's real known_hosts2 and
        // the system ssh_known_hosts{,2} -- so a lookup there reads as a missing file
        // (what ssh-keygen says for one), and a removal is refused outright.
        if (f !== -1 && !inScratch(args[f + 1])) {
          if (args[0] === "-R") throw new Error(`unexpected real file: ssh-keygen -R -f ${args[f + 1]}`);
          throw Object.assign(fail(`Cannot stat ${args[f + 1]}: No such file or directory`), { status: 255 });
        }
        // A bare lookup reads the user's real ~/.ssh/known_hosts; point it at a temp file.
        const real = f === -1 ? [...args, "-f", state.implicitFile] : args;
        return actual.execFileSync(cmd, real, opts as Parameters<typeof actual.execFileSync>[2]);
      }
      throw fail(""); // ssh-add and the rest: nothing there
    },
  });
});

const realChildProcess = await vi.importActual<typeof import("node:child_process")>("node:child_process");
const hasKeygen = (() => {
  try {
    realChildProcess.execFileSync("ssh-keygen", ["-?"], { stdio: "pipe" });
    return true;
  } catch (e) {
    // `ssh-keygen -?` exits non-zero with usage on stderr; only a spawn failure means "absent".
    return (e as { code?: string }).code !== "ENOENT";
  }
})();

const {
  checkKnownHosts,
  diagnose,
  hostKeyAliasPinCommand,
  keyscanCommand,
  knownHostsFilePath,
  NO_USER_KNOWN_HOSTS_FILE_ADVICE,
  PROBE_USER_KNOWN_HOSTS,
  probeKnownHostsFiles,
  removeHostKeyCommand,
  replaceHostKeyAliasCommand,
  replaceHostKeyCommand,
  knownHostsFilesFromSshG,
  resolveScanTarget,
  splitKnownHostsFileList,
} = await import("../diagnose.js");
const { clearKnownHostTypeCache, clearSshConfigCache, formatDiagnostics, readKnownHostsEntries, resolveConfig } =
  await import("../ssh.js");
const { checkGitSsh, fixKnownHosts, testConnection } = await import("../env.js");

/** A fresh ed25519 host key: the wire blob and its base64. */
function hostKey(): { blob: Buffer; b64: string } {
  const { publicKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x as string, "base64url");
  const sshString = (b: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length, 0);
    return Buffer.concat([len, b]);
  };
  const blob = Buffer.concat([sshString(Buffer.from("ssh-ed25519")), sshString(raw)]);
  return { blob, b64: blob.toString("base64") };
}

/** A real ecdsa-sha2-nistp256 host key blob (for the algorithm-order test). */
function ecdsaKey(): string {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  const sshString = (b: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length, 0);
    return Buffer.concat([len, b]);
  };
  return Buffer.concat([
    sshString(Buffer.from("ecdsa-sha2-nistp256")),
    sshString(Buffer.from("nistp256")),
    sshString(point),
  ]).toString("base64");
}

const A = hostKey();
const B = hostKey();
const C = hostKey();

let dir = "";
/** Forward slashes: what both ssh builds print for a configured path, and splittable. */
const p = (name: string) => join(dir, name).replace(/\\/g, "/");
let kh1 = "";
let kh2 = "";
let g1 = "";
let g2 = "";

const write = (file: string, lines: string[]) => writeFileSync(file, `${lines.join("\n")}\n`);

/** `ssh -G` output naming the temp files, as OpenSSH prints them (one line each). */
function sshG(fields: Record<string, string>): string {
  const all = {
    userknownhostsfile: `${kh1} ${kh2}`,
    globalknownhostsfile: `${g1} ${g2}`,
    ...fields,
  };
  return `${Object.entries(all)
    .map(([k, v]) => `${k} ${v}`)
    .join("\n")}\n`;
}

function verifierFor(host: string, port?: number) {
  const resolved = resolveConfig({ host, port, password: "x" });
  return { resolved, verify: asyncVerifier(resolved.connectConfig.hostVerifier) };
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kh-files-"));
  state.dir = dir;
  kh1 = p("known_hosts");
  kh2 = p("known_hosts2");
  g1 = p("ssh_known_hosts");
  g2 = p("ssh_known_hosts2");
  state.implicitFile = p("implicit_known_hosts");
  state.sshG = {};
  state.probe = "";
  state.keyscan = "";
  state.unreadable = new Set();
  state.calls = [];
  clearSshConfigCache();
  clearKnownHostTypeCache();
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

const keygenLookups = () => state.calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-F");
const knownCheck = async (host: string, port?: number) =>
  (await diagnose(host, port)).checks.find((c) => c.name === "Known Hosts") as { status: string; message: string };

describe.skipIf(!hasKeygen)("a host pinned only in a secondary known_hosts file", () => {
  for (const where of ["known_hosts2 (second UserKnownHostsFile)", "the GlobalKnownHostsFile"] as const) {
    describe(where, () => {
      beforeEach(() => {
        const file = where.startsWith("known_hosts2") ? kh2 : g1;
        write(kh1, [`other.test ssh-ed25519 ${C.b64}`]);
        write(file, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
        state.sshG.web = sshG({ hostname: "10.9.8.7", port: "22" });
      });

      it("the verifier accepts the pinned key", async () => {
        expect(await verifierFor("web").verify(A.blob)).toBe(true);
      });

      it("the verifier accepts it under strict mode too (it is pinned, not unknown)", async () => {
        vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
        expect(await verifierFor("web").verify(A.blob)).toBe(true);
      });

      it("a CHANGED key there is rejected as a mismatch, with a removal that names that file", async () => {
        const { resolved, verify } = verifierFor("web");
        expect(await verify(B.blob)).toBe(false);
        expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
        const file = where.startsWith("known_hosts2") ? kh2 : g1;
        expect(resolved.hostKeyRejection?.current?.message).toContain(`ssh-keygen -R "10.9.8.7" -f "${file}"`);
      });

      it("diagnose() agrees: the Known Hosts check passes", async () => {
        expect((await knownCheck("web")).status).toBe("ok");
      });

      it("every lookup names its file with -f", async () => {
        await verifierFor("web").verify(A.blob);
        expect(keygenLookups().length).toBeGreaterThan(0);
        for (const c of keygenLookups()) expect(c.args).toContain("-f");
      });
    });
  }

  it("skips a file that does not exist without spawning for it", async () => {
    write(kh1, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7" });
    expect(await verifierFor("web").verify(A.blob)).toBe(true);
    const files = keygenLookups().map((c) => c.args[c.args.indexOf("-f") + 1]);
    expect(files).not.toContain(kh2);
    expect(files).not.toContain(g1);
  });

  it("an unreadable file is reported by the check and never crashes the verifier", async () => {
    // The first file cannot be read; the entry is in the second, which still counts.
    write(kh1, ["junk"]);
    state.unreadable.add(kh1);
    write(kh2, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7" });
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("web").verify(A.blob)).toBe(true);
    const check = await knownCheck("web");
    expect(check.status).toBe("ok");
    expect(check.message).toContain(kh1);
    expect(check.message).toContain("Permission denied");
  });

  it("orders host-key algorithms from an entry that is only in the global file", async () => {
    write(g1, [`10.9.8.7 ecdsa-sha2-nistp256 ${ecdsaKey()}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7" });
    const { resolved } = verifierFor("web");
    await resolved.applyHostKeyAlgorithms?.();
    expect((resolved.connectConfig.algorithms?.serverHostKey as string[] | undefined)?.[0]).toBe("ecdsa-sha2-nistp256");
  });

  it("UserKnownHostsFile none / GlobalKnownHostsFile none consult nothing", async () => {
    write(kh1, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: "none", globalknownhostsfile: "none" });
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("unknown-host-strict");
  });

  it("splits a path containing a space where only a new path starts", async () => {
    const spaced = join(dir, "with space").replace(/\\/g, "/");
    mkdirSync(spaced);
    const file = `${spaced}/known_hosts`;
    write(file, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${file} ${kh2}` });
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("web").verify(A.blob)).toBe(true);
  });
});

describe.skipIf(!hasKeygen)("a non-22 port across files: only [host]:port entries can reject", () => {
  beforeEach(() => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222" });
  });

  it("a [host]:port entry in the global file decides; a bare entry in the user file cannot accept past it", async () => {
    write(g1, [`[10.9.8.7]:2222 ssh-ed25519 ${A.b64}`]);
    write(kh1, [`10.9.8.7 ssh-ed25519 ${B.b64}`]);
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(true);
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect((await knownCheck("web")).status).toBe("ok");
  });

  it("a bare entry only in known_hosts2 can accept, but a different key is UNKNOWN, not a mismatch", async () => {
    write(kh2, [`10.9.8.7 ssh-ed25519 ${B.b64}`]);
    expect(await verifierFor("web").verify(B.blob)).toBe(true);
    expect(await verifierFor("web").verify(C.blob)).toBe(true); // trust-always on unknown
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    const { resolved, verify } = verifierFor("web");
    expect(await verify(C.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("unknown-host-strict");
    const check = await knownCheck("web");
    expect(check.status).toBe("warning");
    expect(check.message).toContain("only for port 22");
  });
});

describe.skipIf(!hasKeygen)("HostKeyAlias: the alias is the lookup name, bare whatever the port", () => {
  beforeEach(() => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222", hostkeyalias: "web-key" });
  });

  it("accepts a key pinned only under the alias, bare, on port 2222", async () => {
    write(kh2, [`web-key ssh-ed25519 ${A.b64}`]);
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("web").verify(A.blob)).toBe(true);
    expect((await knownCheck("web")).status).toBe("ok");
    for (const c of keygenLookups()) expect(c.args[1]).toBe("web-key");
  });

  it("rejects a different key as a mismatch against the alias entry, even if the HostName entry matches", async () => {
    write(kh1, [`web-key ssh-ed25519 ${A.b64}`, `[10.9.8.7]:2222 ssh-ed25519 ${B.b64}`]);
    const { resolved, verify } = verifierFor("web");
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect(resolved.hostKeyRejection?.current?.message).toContain('ssh-keygen -R "web-key"');
  });

  it("a host pinned only under its HostName is unknown to OpenSSH, so strict mode refuses it", async () => {
    write(kh1, [`[10.9.8.7]:2222 ssh-ed25519 ${A.b64}`, `web ssh-ed25519 ${A.b64}`]);
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("unknown-host-strict");
    // ssh-keyscan cannot resolve the alias: scan the real host, record under the alias.
    const msg = resolved.hostKeyRejection?.current?.message ?? "";
    expect(msg).not.toMatch(/ssh-keyscan[^|]*"web-key"/);
    expect(msg).toContain('"10.9.8.7"');
    expect(msg).toContain("web-key");
  });

  it("a port-qualified [alias]:port entry is not what OpenSSH looks up", async () => {
    write(kh1, [`[web-key]:2222 ssh-ed25519 ${A.b64}`]);
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("web").verify(A.blob)).toBe(false);
    expect((await knownCheck("web")).status).toBe("warning");
  });

  it("diagnose() never suggests ssh-keyscan of the alias, and says how to pin under it", async () => {
    write(kh1, [`[10.9.8.7]:2222 ssh-ed25519 ${A.b64}`]);
    const report = await diagnose("web");
    const known = report.checks.find((c) => c.name === "Known Hosts");
    expect(known?.status).toBe("warning");
    expect(known?.message).toContain("HostKeyAlias");
    const text = [known?.message ?? "", ...report.suggestions].join("\n");
    expect(text).not.toMatch(/ssh-keyscan[^|\n]*"web-key"/);
    expect(text).toMatch(/ssh-keyscan[^|\n]*-p 2222 "10\.9\.8\.7"/);
    expect(text).toContain("web-key");
  });

  it("resolveScanTarget reports the alias", async () => {
    expect(await resolveScanTarget("web")).toMatchObject({ host: "10.9.8.7", port: 2222, hostKeyAlias: "web-key" });
  });
});

describe.skipIf(!hasKeygen)("an internationalized host is looked up by its punycode", () => {
  it("bücher.de matches a pinned xn--bcher-kva.de entry (verifier, readKnownHostsEntries, checkKnownHosts)", async () => {
    write(state.implicitFile, [`xn--bcher-kva.de ssh-ed25519 ${A.b64}`]);
    const { resolved, verify } = verifierFor("bücher.de");
    expect(await verify(A.blob)).toBe(true);
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    const files = { user: [{ path: state.implicitFile }], global: [] };
    expect(readKnownHostsEntries("bücher.de", 22, { files }).map((e) => e.key)).toEqual([A.blob]);
    expect((await checkKnownHosts("bücher.de", 22, [], { files })).status).toBe("ok");
    // No argv ever carries the Unicode spelling.
    for (const c of state.calls) for (const a of c.args) expect(a).toMatch(/^[\x20-\x7e]*$/);
  });

  // An ssh_config alias whose HostName is the IDN: resolveScanTarget used to keep the
  // alias (the IDN fails isValidHostname), so the check looked up `web` and the advice
  // scanned `web`, a name ssh-keyscan cannot resolve -- while ssh_exec verified fine.
  it("an alias whose HostName is an IDN resolves to its punycode for the check and the advice", async () => {
    state.sshG.web = sshG({ hostname: "bücher.de", port: "22" });
    expect(await resolveScanTarget("web")).toMatchObject({ host: "xn--bcher-kva.de", port: 22, fromConfig: true });
    write(kh1, [`xn--bcher-kva.de ssh-ed25519 ${A.b64}`]);
    expect((await knownCheck("web")).status).toBe("ok");
    write(kh1, [`other.test ssh-ed25519 ${C.b64}`]);
    const report = await diagnose("web");
    expect(report.suggestions.join("\n")).toContain('"xn--bcher-kva.de"');
    expect(report.suggestions.join("\n")).not.toContain('"web"');
    for (const c of state.calls) for (const a of c.args) expect(a).toMatch(/^[\x20-\x7e]*$/);
  });

  it("and [xn--bcher-kva.de]:2222 on a non-22 port", async () => {
    write(state.implicitFile, [`[xn--bcher-kva.de]:2222 ssh-ed25519 ${A.b64}`]);
    const { resolved, verify } = verifierFor("bücher.de", 2222);
    expect(await verify(A.blob)).toBe(true);
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    const files = { user: [{ path: state.implicitFile }], global: [] };
    expect((await checkKnownHosts("bücher.de", 2222, [], { files })).status).toBe("ok");
  });
});

describe.skipIf(!hasKeygen)("the auto-diagnose Known Hosts section agrees with the verifier", () => {
  it("passes the caller's ssh_config alias: a key pinned under `web` is not reported missing", async () => {
    write(kh1, [`web ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7" });
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(true);
    expect(await formatDiagnostics("web", undefined, { kind: "unknown", resolved })).not.toContain("Known Hosts");
  });

  it("uses the HostKeyAlias and the configured files", async () => {
    write(kh2, [`web-key ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222", hostkeyalias: "web-key" });
    const { resolved } = verifierFor("web");
    expect(await formatDiagnostics("web", undefined, { kind: "unknown", resolved })).not.toContain("Known Hosts");
  });

  it("an unpinned alias gets alias advice, not ssh-keyscan of the alias", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222", hostkeyalias: "web-key" });
    const { resolved } = verifierFor("web");
    const text = await formatDiagnostics("web", undefined, { kind: "unknown", resolved });
    expect(text).toContain("Known Hosts");
    expect(text).not.toMatch(/ssh-keyscan[^|\n]*"web-key"/);
    expect(text).toContain("web-key");
  });
});

describe.skipIf(!hasKeygen)("ssh_known_hosts_fix writes the FIRST UserKnownHostsFile, under the HostKeyAlias", () => {
  it("records the scanned key under the alias in the first user file only", async () => {
    write(kh1, [`web-key ssh-ed25519 ${B.b64}`]);
    write(kh2, ["# untouched"]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222", hostkeyalias: "web-key" });
    state.keyscan = `|1|c2FsdA==|aGFzaA== ssh-ed25519 ${A.b64}\n`;
    const r = await fixKnownHosts("web");
    expect(r.status).toBe("ok");
    const scan = state.calls.find((c) => c.cmd === "ssh-keyscan");
    expect(scan?.args).toEqual(expect.arrayContaining(["-p", "2222", "10.9.8.7"]));
    const text = readFileSync(kh1, "utf8");
    expect(text).toContain(`web-key ssh-ed25519 ${A.b64}`);
    expect(text).not.toContain(B.b64); // the stale alias entry was removed
    expect(readFileSync(kh2, "utf8")).toBe("# untouched\n");
    clearKnownHostTypeCache();
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("web").verify(A.blob)).toBe(true);
  });

  // OpenSSH accepts a match from ANY file, so a stale key left in a later file stays
  // trusted beside the fresh one. The fix removes it from every USER file that holds it
  // (the files diagnose() / ssh_git_check name) and never edits a global file, which it
  // reports with the root / elevated removal instead.
  it("removes the stale key from a LATER user file too, and reports (not edits) a global one", async () => {
    write(kh1, [`other.test ssh-ed25519 ${C.b64}`]);
    write(kh2, [`10.9.8.7 ssh-ed25519 ${B.b64}`]);
    write(g1, [`10.9.8.7 ssh-ed25519 ${B.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "22" });
    state.keyscan = `10.9.8.7 ssh-ed25519 ${A.b64}\n`;
    const r = await fixKnownHosts("web");
    expect(r.status).toBe("ok");
    expect(readFileSync(kh1, "utf8")).toContain(`10.9.8.7 ssh-ed25519 ${A.b64}`);
    expect(readFileSync(kh2, "utf8")).not.toContain(B.b64);
    expect(readFileSync(g1, "utf8")).toBe(`10.9.8.7 ssh-ed25519 ${B.b64}\n`);
    expect(r.actions).toContain(`Removed old host key for 10.9.8.7 from ${kh2}`);
    const note = r.actions.find((a) => a.includes(g1));
    expect(note).toContain("system-wide");
    expect(note).toContain(`ssh-keygen -R "10.9.8.7" -f "${g1}"`);
  });

  it("refreshes a [host]:port HostKeyAlias the verifier reads, and refuses an unusable one", async () => {
    state.sshG.tun = sshG({ hostname: "127.0.0.1", port: "22", hostkeyalias: "[ex.com]:2222" });
    state.keyscan = `127.0.0.1 ssh-ed25519 ${A.b64}\n`;
    expect((await fixKnownHosts("tun")).status).toBe("ok");
    expect(readFileSync(kh1, "utf8")).toContain(`[ex.com]:2222 ssh-ed25519 ${A.b64}`);
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    expect(await verifierFor("tun").verify(A.blob)).toBe(true);

    state.sshG.bad = sshG({ hostname: "127.0.0.1", port: "22", hostkeyalias: "#x" });
    expect((await fixKnownHosts("bad")).status).toBe("error");
  });
});

// A HostKeyAlias only has to survive an argv (execFile, no shell), not isValidHostname.
// `HostKeyAlias [ex.com]:2222` (the usual idiom for a tunnelled host) and a bare IPv6
// `::1` both fail isValidHostname, and ssh -G prints them verbatim (OpenSSH_10.6p2).
// Gating them on isValidHostname looked up NOTHING, so a pinned host became trust-always.
describe.skipIf(!hasKeygen)("a HostKeyAlias that is not a plain host name is still looked up", () => {
  it("[ex.com]:2222: a CHANGED key is rejected, the pinned one accepted, diagnose agrees", async () => {
    write(kh1, [`[ex.com]:2222 ssh-ed25519 ${A.b64}`, `127.0.0.1 ssh-ed25519 ${A.b64}`]);
    state.sshG.tun = sshG({ hostname: "127.0.0.1", port: "22", hostkeyalias: "[ex.com]:2222" });
    const { resolved, verify } = verifierFor("tun");
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect(await verify(A.blob)).toBe(true);
    expect((await knownCheck("tun")).status).toBe("ok");
    for (const c of keygenLookups()) expect(c.args[1]).toBe("[ex.com]:2222");
  });

  it("a bare IPv6 alias ::1: a CHANGED key is rejected, diagnose agrees", async () => {
    write(kh1, [`::1 ssh-ed25519 ${A.b64}`]);
    state.sshG.v6 = sshG({ hostname: "10.1.1.1", port: "22", hostkeyalias: "::1" });
    const { resolved, verify } = verifierFor("v6");
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect(await verify(A.blob)).toBe(true);
    expect((await knownCheck("v6")).status).toBe("ok");
  });

  it("an alias that cannot go into an argv fails CLOSED, never into the unknown-host path", async () => {
    write(kh1, [`10.1.1.1 ssh-ed25519 ${A.b64}`]);
    state.sshG.bad = sshG({ hostname: "10.1.1.1", port: "22", hostkeyalias: "-oProxyCommand=x" });
    const { resolved, verify } = verifierFor("bad");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("host-key-alias-unusable");
    for (const c of state.calls) expect(c.args).not.toContain("-oProxyCommand=x");
    const check = await knownCheck("bad");
    expect(check.status).toBe("error");
    expect(check.message).toContain("refuse");
  });

  // With NO known_hosts file at all the verifier still fails closed on the alias, so
  // diagnose must not take the "no file, so unpinned and accepted" early return first.
  it("an unusable alias is an error even when no known_hosts file exists", async () => {
    state.sshG.nofile = sshG({ hostname: "10.1.1.1", port: "22", hostkeyalias: "a,b" });
    const { resolved, verify } = verifierFor("nofile");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("host-key-alias-unusable");
    const check = await knownCheck("nofile");
    expect(check.status).toBe("error");
    expect(check.message).toContain("refuse");
  });
});

describe("hostKeyAliasPinCommand: display advice that survives the alias and the configured file", () => {
  it("escapes the alias for sed and for a PowerShell single-quoted replacement", () => {
    const posix = hostKeyAliasPinCommand("a/b&c'd", "10.0.0.1", 22, undefined, "linux");
    expect(posix).toContain(String.raw`s/^[^ ]*/a\/b\&c'\''d/`);
    const win = hostKeyAliasPinCommand("it's$x", "10.0.0.1", 22, undefined, "win32");
    expect(win).toContain("'it''s$$x'");
  });

  it("appends to the first UserKnownHostsFile ssh -G named, not always ~/.ssh/known_hosts", () => {
    const file = { path: "/srv/kh/hosts" };
    expect(hostKeyAliasPinCommand("web-key", "10.0.0.1", 22, undefined, "linux", file)).toContain('>> "/srv/kh/hosts"');
    expect(hostKeyAliasPinCommand("web-key", "10.0.0.1", 22, undefined, "win32", file)).toContain(
      'Out-File -Append -Encoding ascii "/srv/kh/hosts"',
    );
    expect(replaceHostKeyAliasCommand("web-key", "10.0.0.1", 22, undefined, "linux", file)).toContain(
      'ssh-keygen -R "web-key" -f "/srv/kh/hosts"',
    );
  });
});

// The plain (no HostKeyAlias) pin / replace advice used to name ~/.ssh/known_hosts
// whatever ssh -G said, so a host whose first UserKnownHostsFile is elsewhere was told
// to pin into a file neither OpenSSH nor the verifier reads. It now names that file,
// as the alias advice (above) and ssh_known_hosts_fix (which writes it) already did;
// the default file keeps the exact old text.
describe("keyscanCommand / replaceHostKeyCommand: the first UserKnownHostsFile", () => {
  it("appends to a configured file, posix and win32, a path with a space", () => {
    const posix = { path: "/srv/kh dir/hosts" };
    expect(keyscanCommand("web1.test", 2222, "linux", posix)).toBe(
      'ssh-keyscan -H -p 2222 "web1.test" >> "/srv/kh dir/hosts"',
    );
    expect(replaceHostKeyCommand("web1.test", 2222, "linux", posix)).toBe(
      'ssh-keygen -R "[web1.test]:2222" -f "/srv/kh dir/hosts" && ssh-keyscan -H -p 2222 "web1.test" >> "/srv/kh dir/hosts"',
    );
    const win = { path: "D:\\kh dir\\hosts" };
    expect(keyscanCommand("web1.test", 22, "win32", win)).toBe(
      'run ssh_known_hosts_fix with host "web1.test" and port 22, or in PowerShell: ssh-keyscan -H "web1.test" | Out-File -Append -Encoding ascii "D:\\kh dir\\hosts"',
    );
    expect(replaceHostKeyCommand("web1.test", 22, "win32", win)).toContain(
      'ssh-keygen -R "web1.test" -f "D:\\kh dir\\hosts"; ssh-keyscan -H "web1.test" | Out-File -Append -Encoding ascii "D:\\kh dir\\hosts"',
    );
  });

  // The stale entry is removed from the file(s) it was FOUND in (removeFrom), which can
  // be a later UserKnownHostsFile than the one the fresh key is pinned into.
  it("removes from the files the stale entry is in, pins into the first file", () => {
    const first = { path: "/srv/kh_work" };
    const second = { path: "/srv/known_hosts" };
    expect(replaceHostKeyCommand("web1.test", 22, "linux", first, [second])).toBe(
      'ssh-keygen -R "web1.test" -f "/srv/known_hosts" && ssh-keyscan -H "web1.test" >> "/srv/kh_work"',
    );
    expect(replaceHostKeyCommand("web1.test", 22, "linux", first, [first, second])).toBe(
      'ssh-keygen -R "web1.test" -f "/srv/kh_work" && ssh-keygen -R "web1.test" -f "/srv/known_hosts" && ssh-keyscan -H "web1.test" >> "/srv/kh_work"',
    );
    expect(replaceHostKeyCommand("web1.test", 22, "win32", first, [second])).toContain(
      'in PowerShell: ssh-keygen -R "web1.test" -f "/srv/known_hosts"; ssh-keyscan -H "web1.test" | Out-File -Append -Encoding ascii "/srv/kh_work"',
    );
    // Nothing found: the first file, exactly as before.
    expect(replaceHostKeyCommand("web1.test", 22, "linux", first, [])).toBe(
      replaceHostKeyCommand("web1.test", 22, "linux", first),
    );
    expect(replaceHostKeyAliasCommand("k", "10.0.0.1", 22, undefined, "linux", first, [second])).toMatch(
      /^ssh-keygen -R "k" -f "\/srv\/known_hosts" && ssh-keyscan[^\n]*>> "\/srv\/kh_work"$/,
    );
  });

  // A GlobalKnownHostsFile needs root (an elevated shell on Windows) to edit. Chained
  // with `&&`, a permission failure there also skipped the re-pin. OpenSSH accepts a
  // match from any file, so the user-file removal plus the pin is the working fix; the
  // global removal is split out as its own, privileged step.
  it("splits a global file's removal out of the chain, as a root / elevated step", () => {
    const first = { path: "/srv/kh_work" };
    const second = { path: "/srv/known_hosts" };
    const global = { path: "/etc/ssh/ssh_known_hosts", global: true as const };
    expect(replaceHostKeyCommand("web1.test", 22, "linux", first, [second, global])).toBe(
      'ssh-keygen -R "web1.test" -f "/srv/known_hosts" && ssh-keyscan -H "web1.test" >> "/srv/kh_work" -- then, as root, retire the stale key from the system-wide known_hosts file too: sudo ssh-keygen -R "web1.test" -f "/etc/ssh/ssh_known_hosts"',
    );
    // Only in the global file: pin into the first user file, then the root step.
    expect(replaceHostKeyCommand("web1.test", 22, "linux", first, [global])).toBe(
      'ssh-keyscan -H "web1.test" >> "/srv/kh_work" -- then, as root, retire the stale key from the system-wide known_hosts file too: sudo ssh-keygen -R "web1.test" -f "/etc/ssh/ssh_known_hosts"',
    );
    expect(removeHostKeyCommand("web1.test", 22, "linux", first, [global])).toBe(
      'sudo ssh-keygen -R "web1.test" -f "/etc/ssh/ssh_known_hosts" (a system-wide known_hosts file: run it as root)',
    );
    const winGlobal = { path: "C:\\ProgramData\\ssh\\ssh_known_hosts", global: true as const };
    const win = replaceHostKeyCommand("web1.test", 22, "win32", { path: "D:\\kh" }, [winGlobal]);
    expect(win).toContain('in PowerShell: ssh-keyscan -H "web1.test" | Out-File -Append -Encoding ascii "D:\\kh"');
    expect(win).toMatch(
      /-- then, from an elevated PowerShell, retire the stale key from the system-wide known_hosts file too: ssh-keygen -R "web1\.test" -f "C:\\ProgramData\\ssh\\ssh_known_hosts"$/,
    );
    expect(win).not.toContain("sudo");
    expect(replaceHostKeyAliasCommand("k", "10.0.0.1", 22, undefined, "linux", first, [second, global])).toMatch(
      /^ssh-keygen -R "k" -f "\/srv\/known_hosts" && ssh-keyscan[^\n]*>> "\/srv\/kh_work" -- then, as root, [^\n]*: sudo ssh-keygen -R "k" -f "\/etc\/ssh\/ssh_known_hosts"$/,
    );
  });

  it("single-quotes a path the shell's double quotes would expand", () => {
    expect(keyscanCommand("h.test", 22, "linux", { path: "/srv/k$h/hosts" })).toBe(
      "ssh-keyscan -H \"h.test\" >> '/srv/k$h/hosts'",
    );
    expect(keyscanCommand("h.test", 22, "win32", { path: "C:\\k$h\\it's" })).toContain(
      "Out-File -Append -Encoding ascii 'C:\\k$h\\it''s'",
    );
    expect(replaceHostKeyCommand("h.test", 22, "linux", { path: "/srv/k$h/hosts" })).toContain(
      "ssh-keygen -R \"h.test\" -f '/srv/k$h/hosts'",
    );
    // Interactive bash history-expands `!` inside double quotes.
    expect(keyscanCommand("h.test", 22, "linux", { path: "/srv/k!h/hosts" })).toBe(
      "ssh-keyscan -H \"h.test\" >> '/srv/k!h/hosts'",
    );
  });

  it("the default file (implicit, ssh -G's explicit spelling, or none) keeps the exact old text", () => {
    const home = join(homedir(), ".ssh", "known_hosts");
    const defaults = [
      undefined,
      { path: home, implicit: true },
      { path: home },
      ...(process.platform === "win32"
        ? [{ path: home.replace(/\\/g, "/") }, { path: home.toUpperCase() }] // MSYS ssh -G / case
        : []),
    ];
    for (const file of defaults) {
      expect(keyscanCommand("web1.test", 2222, process.platform, file)).toBe(keyscanCommand("web1.test", 2222));
      expect(replaceHostKeyCommand("web1.test", 2222, process.platform, file)).toBe(
        replaceHostKeyCommand("web1.test", 2222),
      );
      expect(hostKeyAliasPinCommand("k", "10.0.0.1", 22, undefined, process.platform, file)).toBe(
        hostKeyAliasPinCommand("k", "10.0.0.1", 22),
      );
    }
    expect(keyscanCommand("web1.test", 22, "linux")).toBe('ssh-keyscan -H "web1.test" >> ~/.ssh/known_hosts');
  });
});

describe.skipIf(!hasKeygen)("pin advice names the configured first UserKnownHostsFile", () => {
  let custom = "";
  beforeEach(() => {
    const spaced = join(dir, "kh dir").replace(/\\/g, "/");
    mkdirSync(spaced);
    custom = `${spaced}/hosts`;
    write(custom, [`other.test ssh-ed25519 ${C.b64}`]);
  });
  const files = () => `${custom} ${kh2}`;

  it("diagnose(): an unpinned host's Known Hosts message and suggestion", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    const report = await diagnose("web");
    const known = report.checks.find((c) => c.name === "Known Hosts");
    expect(known?.status).toBe("warning");
    expect(known?.message).toContain(`"${custom}"`);
    expect(known?.message).not.toContain("~/.ssh/known_hosts");
    expect(known?.message).not.toContain("USERPROFILE");
    // A miss in a configured file is ssh-keygen -F's silent exit 1, not an unreadable file.
    expect(known?.message).not.toContain("Could not read");
    expect(report.suggestions.find((s) => s.startsWith("Add host key:"))).toContain(`"${custom}"`);
  });

  it("checkKnownHosts: a host pinned only bare, on port 2222", async () => {
    write(custom, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", port: "2222", userknownhostsfile: files() });
    const known = await knownCheck("web");
    expect(known.message).toContain("only for port 22");
    expect(known.message).toContain(`"${custom}"`);
  });

  it("the verifier: unknown host under strict mode", async () => {
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("unknown-host-strict");
    expect(resolved.hostKeyRejection?.current?.message).toContain(`"${custom}"`);
  });

  it("the verifier: a changed key names the file the entry is in", async () => {
    write(custom, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    const { resolved, verify } = verifierFor("web");
    expect(await verify(B.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect(resolved.hostKeyRejection?.current?.message).toContain(`ssh-keygen -R "10.9.8.7" -f "${custom}"`);
  });

  it("the auto-diagnose Known Hosts section", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    const { resolved } = verifierFor("web");
    const text = await formatDiagnostics("web", undefined, { kind: "unknown", resolved });
    expect(text).toMatch(new RegExp(`Add host key: [^\\n]*"${custom.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`));
  });

  it("diagnose(): a changed key on the probe -- the fix removes from and pins into that file", async () => {
    write(custom, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    state.probe =
      "Host key for 10.9.8.7 has changed and you have requested strict checking.\nHost key verification failed.";
    const report = await diagnose("web");
    const conn = report.checks.find((c) => c.name === "Connectivity");
    expect(conn?.message).toContain(`-f "${custom}"`);
    const text = report.suggestions.join("\n");
    expect(text).toContain(`ssh-keygen -R "10.9.8.7" -f "${custom}"`);
    expect(text).toMatch(/ssh-keyscan -H "10\.9\.8\.7"[^\n]*"[^"\n]*kh dir\/hosts"/);
  });

  it("diagnose(): strict-mode refusal of an unpinned host on the probe", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    state.probe =
      "No ED25519 host key is known for 10.9.8.7 and you have requested strict checking.\nHost key verification failed.";
    const report = await diagnose("web");
    const conn = report.checks.find((c) => c.name === "Connectivity");
    expect(conn?.message).toContain("To pin it:");
    expect(conn?.message).toContain(`"${custom}"`);
  });

  // `UserKnownHostsFile ~/.ssh/kh_work ~/.ssh/known_hosts` with the stale key in the
  // SECOND file (temp-dir stand-ins for both, so nothing under the real ~/.ssh is read).
  // `ssh-keygen -R ... -f kh_work` would remove nothing and the probe would keep refusing.
  describe("a stale key in a LATER UserKnownHostsFile", () => {
    let work = "";
    const changed =
      "Host key for 10.9.8.7 has changed and you have requested strict checking.\nHost key verification failed.";
    beforeEach(() => {
      work = p("kh_work");
      write(work, [`other.test ssh-ed25519 ${C.b64}`]);
      write(kh1, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
      state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${work} ${kh1}` });
      state.probe = changed;
    });

    it("diagnose(): the check and the suggestions remove from that file, pin into the first", async () => {
      const report = await diagnose("web");
      const conn = report.checks.find((c) => c.name === "Connectivity");
      const text = [conn?.message ?? "", ...report.suggestions].join("\n");
      expect(conn?.message).toContain(`ssh-keygen -R "10.9.8.7" -f "${kh1}"`);
      expect(report.suggestions.join("\n")).toContain(`ssh-keygen -R "10.9.8.7" -f "${kh1}"`);
      expect(text).not.toContain(`ssh-keygen -R "10.9.8.7" -f "${work}"`);
      expect(text).toMatch(
        new RegExp(`ssh-keyscan -H "10\\.9\\.8\\.7"[^\\n]*"${work.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`),
      );
    });

    it("ssh_git_check: the same files", async () => {
      const r = await checkGitSsh("web");
      expect(r.message).toContain(`ssh-keygen -R "10.9.8.7" -f "${kh1}"`);
      expect(r.message).not.toContain(`ssh-keygen -R "10.9.8.7" -f "${work}"`);
    });
  });

  it("diagnose(): a stale key in the GlobalKnownHostsFile gets a separate privileged step", async () => {
    write(g1, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    state.probe =
      "Host key for 10.9.8.7 has changed and you have requested strict checking.\nHost key verification failed.";
    const text = (await diagnose("web")).suggestions.join("\n");
    const how = process.platform === "win32" ? "from an elevated PowerShell" : "as root";
    const sudo = process.platform === "win32" ? "" : "sudo ";
    expect(text).toContain(`-- then, ${how}, retire the stale key`);
    expect(text).toContain(`${sudo}ssh-keygen -R "10.9.8.7" -f "${g1}"`);
    expect(text).not.toMatch(new RegExp(`-f "${g1.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}" (&&|;) ssh-keyscan`));
  });

  it("ssh_known_hosts_fix writes the same file the advice names", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: files() });
    state.keyscan = `10.9.8.7 ssh-ed25519 ${A.b64}\n`;
    expect((await fixKnownHosts("web")).status).toBe("ok");
    expect(readFileSync(custom, "utf8")).toContain(`10.9.8.7 ssh-ed25519 ${A.b64}`);
  });

  // There is no user file then: the old fallback (`>> ~/.ssh/known_hosts`) named a file
  // that neither OpenSSH nor the verifier reads for this host.
  it("UserKnownHostsFile none: the advice says there is no user file, not ~/.ssh/known_hosts", async () => {
    write(g1, [`other.test ssh-ed25519 ${C.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: "none" });
    const known = await knownCheck("web");
    expect(known.message).toContain(NO_USER_KNOWN_HOSTS_FILE_ADVICE);
    expect(known.message).not.toContain("~/.ssh/known_hosts");
    expect(known.message).not.toContain("USERPROFILE");
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    const { resolved, verify } = verifierFor("web");
    expect(await verify(A.blob)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.message).toContain(NO_USER_KNOWN_HOSTS_FILE_ADVICE);
  });

  it("UserKnownHostsFile none: every builder says so", () => {
    for (const platform of ["linux", "win32"] as const) {
      expect(keyscanCommand("h.test", 22, platform, null)).toBe(NO_USER_KNOWN_HOSTS_FILE_ADVICE);
      expect(replaceHostKeyCommand("h.test", 22, platform, null)).toBe(NO_USER_KNOWN_HOSTS_FILE_ADVICE);
      expect(hostKeyAliasPinCommand("k", "h.test", 22, "web", platform, null)).toBe(NO_USER_KNOWN_HOSTS_FILE_ADVICE);
      expect(replaceHostKeyAliasCommand("k", "h.test", 22, "web", platform, null)).toBe(
        NO_USER_KNOWN_HOSTS_FILE_ADVICE,
      );
    }
  });
});

// The diagnostic probe (ssh_test, ssh_diagnose's connectivity check, ssh_git_check)
// used to read only ~/.ssh/known_hosts{,2}, whatever ssh -G said. With a custom first
// UserKnownHostsFile, the advice above then removed / pinned in a file the probe never
// read: its refusal (a changed key in a default file, or an unpinned host under strict
// mode) came back unchanged after following it. The probe now reads what ssh -G named.
describe.skipIf(!hasKeygen)("the probe reads the known_hosts files ssh -G named", () => {
  let custom = "";
  beforeEach(() => {
    const spaced = join(dir, "kh dir").replace(/\\/g, "/");
    mkdirSync(spaced);
    custom = `${spaced}/hosts`;
  });
  const probeCalls = () => state.calls.filter((c) => c.cmd === "ssh" && c.args[0] !== "-G");
  const opt = (args: string[], key: string) =>
    args.filter((a, i) => args[i - 1] === "-o" && a.startsWith(`${key}=`)).map((a) => a.slice(key.length + 1));
  const expectReadsConfigured = () => {
    const calls = probeCalls();
    expect(calls.length).toBeGreaterThan(0);
    for (const { args } of calls) {
      expect(opt(args, "UserKnownHostsFile")).toEqual([`/dev/null "${custom}" ${kh2}`]);
      expect(opt(args, "GlobalKnownHostsFile")).toEqual([`${g1} ${g2}`]);
      expect(opt(args, "StrictHostKeyChecking")).toEqual(["accept-new"]);
    }
  };

  it("diagnose()", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${custom} ${kh2}` });
    await diagnose("web");
    expectReadsConfigured();
  });

  it("ssh_test (testConnection)", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${custom} ${kh2}` });
    await testConnection("web");
    expectReadsConfigured();
  });

  it("ssh_git_check (checkGitSsh)", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${custom} ${kh2}` });
    await checkGitSsh("web");
    expectReadsConfigured();
  });

  it("without a usable ssh -G it keeps the old isolation exactly", async () => {
    await testConnection("noconfig.test");
    for (const { args } of probeCalls()) {
      expect(opt(args, "UserKnownHostsFile")).toEqual([PROBE_USER_KNOWN_HOSTS]);
      expect(opt(args, "GlobalKnownHostsFile")).toEqual(["/dev/null"]);
    }
  });

  it("UserKnownHostsFile none / GlobalKnownHostsFile none: the null device alone", async () => {
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: "none", globalknownhostsfile: "none" });
    await testConnection("web");
    for (const { args } of probeCalls()) {
      expect(opt(args, "UserKnownHostsFile")).toEqual(["/dev/null"]);
      expect(opt(args, "GlobalKnownHostsFile")).toEqual(["/dev/null"]);
    }
  });

  it("a changed key refused by the probe: the advice targets a file the probe read", async () => {
    write(custom, [`10.9.8.7 ssh-ed25519 ${A.b64}`]);
    state.sshG.web = sshG({ hostname: "10.9.8.7", userknownhostsfile: `${custom} ${kh2}` });
    state.probe =
      "Host key for 10.9.8.7 has changed and you have requested strict checking.\nHost key verification failed.";
    const report = await diagnose("web");
    expect(report.suggestions.join("\n")).toContain(`-f "${custom}"`);
    expectReadsConfigured();
  });
});

// ssh_test and ssh_git_check passed no HostKeyAlias to otherHostRefusalNote, so a strict
// refusal of the target's own alias got the generic "a ProxyJump hop, or the
// HostKeyAlias" wording instead of the alias-pin advice diagnose() gives.
describe("ssh_test / ssh_git_check: a strict refusal of the target's own HostKeyAlias", () => {
  const refusal =
    "No ED25519 host key is known for pinned.alias.test and you have requested strict checking.\nHost key verification failed.";
  for (const [name, run] of [
    ["ssh_test", () => testConnection("web")],
    ["ssh_git_check", () => checkGitSsh("web")],
  ] as const) {
    it(`${name}: alias-pin advice into the configured first file`, async () => {
      vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
      state.sshG.web = sshG({ hostname: "10.9.8.7", hostkeyalias: "pinned.alias.test", userknownhostsfile: kh2 });
      state.probe = refusal;
      const r = await run();
      expect(r.message).toContain("own HostKeyAlias");
      expect(r.message).toContain(`"${kh2}"`);
      expect(r.message).not.toContain("a ProxyJump hop, or the HostKeyAlias");
    });
  }
});

describe("probeKnownHostsFiles: the paths as ssh option words", () => {
  const home = process.platform === "win32" ? "C:\\Users\\x" : "/home/x";
  const at = (...parts: string[]) => join(home, ...parts);
  it("spells OpenSSH's default user files as ~ (as before), anything else absolute", () => {
    const r = probeKnownHostsFiles(
      {
        user: [{ path: at(".ssh", "known_hosts") }, { path: at(".ssh", "known_hosts2") }, { path: "/srv/kh" }],
        global: [{ path: "/etc/ssh/ssh_known_hosts" }],
      },
      process.platform,
      home,
    );
    expect(r).toEqual({
      user: ["~/.ssh/known_hosts", "~/.ssh/known_hosts2", "/srv/kh"],
      global: ["/etc/ssh/ssh_known_hosts"],
    });
  });

  it("forward slashes on win32; a space quoted; % doubled (ssh percent-expands the option)", () => {
    const r = probeKnownHostsFiles(
      { user: [{ path: "D:\\kh dir\\50%\\hosts" }], global: [{ path: "C:\\ProgramData\\ssh\\ssh_known_hosts" }] },
      "win32",
      "C:\\Users\\x",
    );
    expect(r).toEqual({ user: ['"D:/kh dir/50%%/hosts"'], global: ["C:/ProgramData/ssh/ssh_known_hosts"] });
  });

  // OpenSSH percent-expands (and tilde-expands) UserKnownHostsFile only (ssh.c, the
  // options.user_hostfiles loop); GlobalKnownHostsFile is opened as written. A doubled
  // `%` there names a different file, and `~` would be taken literally.
  it("a GlobalKnownHostsFile is written as-is: no %-doubling, no ~ spelling", () => {
    const r = probeKnownHostsFiles(
      {
        user: [{ path: "/srv/50%/hosts" }],
        global: [{ path: "/etc/ssh/50%/ssh_known_hosts" }, { path: at(".ssh", "known_hosts") }],
      },
      process.platform,
      home,
    );
    const abs =
      process.platform === "win32" ? at(".ssh", "known_hosts").replaceAll("\\", "/") : at(".ssh", "known_hosts");
    expect(r).toEqual({ user: ["/srv/50%%/hosts"], global: ["/etc/ssh/50%/ssh_known_hosts", abs] });
  });

  it("drops a path ssh_config cannot quote (a double quote in it)", () => {
    expect(probeKnownHostsFiles({ user: [{ path: '/srv/a"b' }], global: [] }, "linux", "/home/x")).toEqual({
      user: [],
      global: [],
    });
  });

  it("no files known (no usable ssh -G): undefined, and the probe keeps its old options", () => {
    expect(probeKnownHostsFiles(undefined)).toBeUndefined();
  });
});

describe("ssh -G file-list lines, as both ssh builds print them", () => {
  it("splits on a space only where a new absolute path starts", () => {
    expect(splitKnownHostsFileList("/c/Users/jeff/.ssh/known_hosts /c/Users/jeff/.ssh/known_hosts2")).toEqual([
      "/c/Users/jeff/.ssh/known_hosts",
      "/c/Users/jeff/.ssh/known_hosts2",
    ]);
    expect(
      splitKnownHostsFileList("C:\\Users\\John Smith/.ssh/known_hosts C:\\Users\\John Smith/.ssh/known_hosts2"),
    ).toEqual(["C:\\Users\\John Smith/.ssh/known_hosts", "C:\\Users\\John Smith/.ssh/known_hosts2"]);
    expect(
      splitKnownHostsFileList("__PROGRAMDATA__\\ssh/ssh_known_hosts __PROGRAMDATA__\\ssh/ssh_known_hosts2"),
    ).toHaveLength(2);
    expect(splitKnownHostsFileList("none")).toEqual([]);
  });

  it("maps Win32-OpenSSH's __PROGRAMDATA__ placeholder, an MSYS drive path and a leading ~", () => {
    vi.stubEnv("PROGRAMDATA", "D:\\PD");
    expect(knownHostsFilePath("__PROGRAMDATA__\\ssh/ssh_known_hosts", "win32")).toBe("D:\\PD\\ssh/ssh_known_hosts");
    expect(knownHostsFilePath("/c/Users/jeff/.ssh/known_hosts", "win32")).toBe("C:/Users/jeff/.ssh/known_hosts");
    expect(knownHostsFilePath("/etc/ssh/ssh_known_hosts", "linux")).toBe("/etc/ssh/ssh_known_hosts");
    expect(knownHostsFilePath("~/.ssh/known_hosts", "linux", "/home/u")).toBe(join("/home/u", ".ssh/known_hosts"));
  });

  it("a missing keyword keeps OpenSSH's default for that half; `none` empties it", () => {
    const files = knownHostsFilesFromSshG({ userknownhostsfile: "none" }, "linux", "/home/u");
    expect(files.user).toEqual([]);
    expect(files.global.map((f) => f.path)).toEqual(["/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"]);
    const defaults = knownHostsFilesFromSshG({}, "linux", "/home/u");
    expect(defaults.user[0]).toEqual({ path: join("/home/u", ".ssh", "known_hosts"), implicit: true });
    expect(defaults.global.every((f) => f.global === true)).toBe(true);
  });

  // OpenSSH tilde-expands UserKnownHostsFile only: `ssh -G -o GlobalKnownHostsFile=~/g`
  // prints `~/g` raw (OpenSSH_10.6p2 MSYS, OpenSSH_for_Windows_9.5p2), and ssh opens
  // that literal path. Expanding it read $HOME/g, a file ssh never reads.
  it("expands ~ in a user file, not in a global one; global entries are marked", () => {
    const files = knownHostsFilesFromSshG(
      { userknownhostsfile: "~/u", globalknownhostsfile: "~/g" },
      "linux",
      "/home/u",
    );
    expect(files.user).toEqual([{ path: join("/home/u", "u") }]);
    expect(files.global).toEqual([{ path: "~/g", global: true }]);
  });
});

// The harness itself: every `ssh-keygen -F/-R -f <file>` it passes to the real binary must
// name a file in this test's temp dir. Without a canned `ssh -G` the files come from
// defaultKnownHostsFiles() -- the developer's real ~/.ssh/known_hosts2 and the system
// ssh_known_hosts{,2} -- so a read there made a case depend on the machine, and a `-R`
// would have edited the developer's own file.
describe.skipIf(!hasKeygen)("the harness stays inside the test's temp dir", () => {
  let outside = "";
  beforeEach(() => {
    outside = mkdtempSync(join(tmpdir(), "kh-outside-"));
  });
  afterEach(() => rmSync(outside, { recursive: true, force: true }));

  it("a lookup in a file outside it reads as a missing file, not the file's content", async () => {
    const file = join(outside, "known_hosts2").replace(/\\/g, "/");
    write(file, [`outside.test ssh-ed25519 ${A.b64}`]);
    const cp = await import("node:child_process");
    let out = "";
    let err: unknown;
    try {
      out = String(cp.execFileSync("ssh-keygen", ["-F", "outside.test", "-f", file]));
    } catch (e) {
      err = e;
    }
    expect(out).not.toContain(A.b64);
    expect(String((err as { stderr?: Buffer })?.stderr ?? "")).toMatch(/Cannot stat .*No such file or directory/);
    // The same file counts once it is not "real": the default-files path still works.
    expect(
      (await checkKnownHosts("outside.test", 22, [], { files: { user: [{ path: file }], global: [] } })).status,
    ).toBe("warning");
  });

  it("a removal from a file outside it is refused outright", async () => {
    const file = join(outside, "known_hosts2").replace(/\\/g, "/");
    write(file, [`outside.test ssh-ed25519 ${A.b64}`]);
    const cp = await import("node:child_process");
    expect(() => cp.execFileSync("ssh-keygen", ["-R", "outside.test", "-f", file])).toThrow(/unexpected real file/);
    expect(readFileSync(file, "utf8")).toContain(A.b64);
  });
});
