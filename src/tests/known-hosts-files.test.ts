import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
}));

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
  knownHostsFilePath,
  replaceHostKeyAliasCommand,
  knownHostsFilesFromSshG,
  resolveScanTarget,
  splitKnownHostsFileList,
} = await import("../diagnose.js");
const { clearKnownHostTypeCache, clearSshConfigCache, formatDiagnostics, readKnownHostsEntries, resolveConfig } =
  await import("../ssh.js");
const { fixKnownHosts } = await import("../env.js");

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
  });
});
