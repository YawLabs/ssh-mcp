import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// A CHANGED host key on a ProxyJump hop, or under a HostKeyAlias, is about THAT name.
//
// The probe-based paths (diagnose()'s connectivity check, ssh_test, ssh_git_check)
// used to answer every host-key-mismatch with "replace <target>'s key", but OpenSSH's
// refusal names whatever it looked up: the hop's `[HostName]:port`, or the alias. The
// advice then pointed at an entry that was never the problem.
//
// Fixtures: captured 2026-12-08 from OpenSSH_10.6p2 (MSYS, Git for Windows) and
// OpenSSH_for_Windows_9.5p2 against LOCAL ssh2 servers (target on 127.0.0.1:56809,
// hop on 127.0.0.2:56810) with a deliberately wrong key pinned in a temp known_hosts
// via a temp -F config, StrictHostKeyChecking yes and accept-new. Both builds printed
// byte-identical lines for every case (only the temp dir is replaced); MSYS alone
// added the post-quantum warning on the via-hop run.
// ---------------------------------------------------------------------------

const KH = "C:/Users/dev/AppData/Local/Temp/kh-cap-Ab12Cd/known_hosts";
const banner = (fp: string, offending: string) =>
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
  "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
  "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
  "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n" +
  "Someone could be eavesdropping on you right now (man-in-the-middle attack)!\n" +
  "It is also possible that a host key has just been changed.\n" +
  "The fingerprint for the ED25519 key sent by the remote host is\n" +
  `${fp}.\n` +
  "Please contact your system administrator.\n" +
  "Add correct host key in /dev/null to get rid of this message.\n" +
  `${offending}\n`;
const TARGET_FP = "SHA256:uepmuNeBw/e9KlQS0/IJI2dZBP+PtQ2p5uOZ++9pJjs";
const HOP_FP = "SHA256:USNAQ/bLVYZLptR1cHZUIYtUhak+cgzkUXpnpUMJ1QM";

/** The target reached directly, its `[127.0.0.1]:56809` entry wrong (line 2). */
const DIRECT =
  banner(TARGET_FP, `Offending ED25519 key in ${KH}:2`) +
  "Host key for [127.0.0.1]:56809 has changed and you have requested strict checking.\n" +
  "Host key verification failed.\n";

/** Via ProxyJump, the HOP's `[127.0.0.2]:56810` entry wrong (line 2). */
const HOP =
  banner(HOP_FP, `Offending ED25519 key in ${KH}:2`) +
  "Host key for [127.0.0.2]:56810 has changed and you have requested strict checking.\n" +
  "Host key verification failed.\n" +
  "Connection closed by UNKNOWN port 65535\n";

/** Via ProxyJump, the TARGET's entry wrong (line 1); MSYS's post-quantum warning first. */
const TARGET_VIA_HOP =
  "** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
  '** This session may be vulnerable to "store now, decrypt later" attacks.\n' +
  "** The server may need to be upgraded. See https://openssh.com/pq.html\n" +
  banner(TARGET_FP, `Offending ED25519 key in ${KH}:1`) +
  "Host key for [127.0.0.1]:56809 has changed and you have requested strict checking.\n" +
  "Host key verification failed.\n";

/** HostKeyAlias pinned.alias.test on port 56809: OpenSSH names the alias BARE. */
const ALIAS =
  banner(TARGET_FP, `Offending ED25519 key in ${KH}:1`) +
  "Host key for pinned.alias.test has changed and you have requested strict checking.\n" +
  "Host key verification failed.\n";

interface Call {
  cmd: string;
  args: string[];
}
let calls: Call[] = [];
/** What the probe / `ssh -T` prints (always a failure exit). */
let sshOutput = "";
/** `ssh -G <host>` output per host; a host not listed fails (no config). */
let sshG: Record<string, string> = {};

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fail = (text: string) =>
    Object.assign(new Error("Command failed"), { stdout: Buffer.from(""), stderr: Buffer.from(text) });
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[]) => {
      calls.push({ cmd, args });
      if (cmd === "ssh" && args[0] === "-G") {
        const host = args[args.length - 1];
        if (Object.hasOwn(sshG, host)) return sshG[host];
        throw fail("no -G");
      }
      if (cmd === "ssh") throw fail(sshOutput);
      // ssh-add, ssh-keygen -F, ...: nothing known.
      throw fail("");
    },
  });
});

// diagnose() also runs checkSshKeys, checkSshConfig and checkKnownHosts' existsSync, so
// without this the report depended on the developer's real ~/.ssh. Here known_hosts
// "exists" (so checkKnownHosts runs its -- faked -- lookups) and everything else under
// ~/.ssh is absent, as f3-config-target.test.ts does; the report is the same on every box.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const underSsh = (p: unknown) => /[\\/]\.ssh([\\/]|$)/.test(String(p));
  return {
    ...actual,
    existsSync: (p: unknown) => (underSsh(p) ? /known_hosts$/.test(String(p)) : actual.existsSync(p as string)),
  };
});

import {
  changedHostKey,
  checkConnectivity,
  diagnose,
  replaceHostKeyAliasCommand,
  replaceHostKeyCommand,
} from "../diagnose.js";
import { checkGitSsh, testConnection } from "../env.js";

const realPlatform = Object.getOwnPropertyDescriptor(process, "platform");
const setPlatform = (value: NodeJS.Platform) =>
  Object.defineProperty(process, "platform", { value, configurable: true });

beforeEach(() => {
  calls = [];
  sshOutput = "";
  sshG = {
    viahop: "hostname 127.0.0.1\nport 56809\nproxyjump hop\n",
    aliased: "hostname 127.0.0.1\nport 56809\nhostkeyalias pinned.alias.test\n",
    direct: "hostname 127.0.0.1\nport 56809\n",
  };
  vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "");
  vi.stubEnv("SSH_MCP_STRICT_HOST_KEY", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
  if (realPlatform) Object.defineProperty(process, "platform", realPlatform);
});

const TARGET = { host: "127.0.0.1", port: 56809, fromConfig: true };

describe("changedHostKey parses OpenSSH's changed-key refusal", () => {
  it("reads a bracketed [host]:port name and the Offending FILE:LINE", () => {
    expect(changedHostKey(HOP)).toEqual({
      name: "[127.0.0.2]:56810",
      host: "127.0.0.2",
      port: 56810,
      offending: `${KH}:2`,
    });
  });

  it("reads a bare name (a HostKeyAlias, or a port-22 host) as port 22", () => {
    expect(changedHostKey(ALIAS)).toEqual({
      name: "pinned.alias.test",
      host: "pinned.alias.test",
      port: 22,
      offending: `${KH}:1`,
    });
  });

  it("survives CRLF output", () => {
    expect(changedHostKey(HOP.replace(/\n/g, "\r\n"))).toMatchObject({ port: 56810, offending: `${KH}:2` });
  });

  it("brackets a bracketed IPv6 name's address for the commands", () => {
    expect(changedHostKey("Host key for [::1]:2222 has changed and you have requested strict checking.")).toMatchObject(
      { host: "[::1]", port: 2222 },
    );
  });

  it("is undefined with no refusal line, or a name unsafe to put in a command", () => {
    expect(changedHostKey("Host key verification failed.")).toBeUndefined();
    expect(changedHostKey("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!")).toBeUndefined();
    expect(
      changedHostKey("Host key for -oProxyCommand=x has changed and you have requested strict checking."),
    ).toBeUndefined();
    expect(changedHostKey('Host key for a"b has changed and you have requested strict checking.')).toBeUndefined();
  });
});

for (const platform of ["linux", "win32"] as const) {
  describe(`a changed key on another name is attributed to that name (${platform})`, () => {
    beforeEach(() => setPlatform(platform));

    const hopFix = () => replaceHostKeyCommand("127.0.0.2", 56810, platform);
    const targetFix = () => replaceHostKeyCommand("127.0.0.1", 56809, platform);

    describe("diagnose()'s connectivity check", () => {
      it("a hop's changed key names the hop, its port, the offending line, and replaces the HOP's key", async () => {
        sshOutput = HOP;
        const r = await checkConnectivity("viahop", undefined, TARGET);
        expect(r.status).toBe("error");
        expect(r.message).toContain('"[127.0.0.2]:56810"');
        expect(r.message).toContain(`${KH}:2`);
        expect(r.message).toContain(hopFix());
        expect(r.message).not.toContain(targetFix());
        // Still matched by diagnose()'s suggestion trigger.
        expect(r.message).toContain("Host key verification");
      });

      it("a HostKeyAlias's changed key names the alias and replaces it", async () => {
        sshOutput = ALIAS;
        const r = await checkConnectivity("aliased", undefined, TARGET);
        expect(r.message).toContain('"pinned.alias.test"');
        expect(r.message).toContain(replaceHostKeyCommand("pinned.alias.test", 22, platform));
        expect(r.message).toContain("HostKeyAlias");
        expect(r.message).not.toContain(targetFix());
        // Without the target's alias in hand, the wording must not claim the name is not
        // the target's own entry -- it may be exactly the target's HostKeyAlias.
        expect(r.message).not.toContain("is not aliased's own entry");
      });

      it("the TARGET's own HostKeyAlias: scan the HostName, record under the alias -- never ssh-keyscan of the alias", async () => {
        sshOutput = ALIAS;
        const target = { ...TARGET, hostKeyAlias: "pinned.alias.test" };
        const r = await checkConnectivity("aliased", undefined, target);
        expect(r.message).toContain(
          replaceHostKeyAliasCommand("pinned.alias.test", "127.0.0.1", 56809, "aliased", platform),
        );
        expect(r.message).not.toMatch(/ssh-keyscan[^|;&\n]*"pinned\.alias\.test"/);
        expect(r.message).not.toContain("ProxyJump hop");
      });

      it("diagnose() resolves the alias and its suggestions never ssh-keyscan it", async () => {
        sshOutput = ALIAS;
        const report = await diagnose("aliased");
        expect(report.target?.hostKeyAlias).toBe("pinned.alias.test");
        const text = [...report.suggestions, ...report.checks.map((c) => c.message)].join("\n");
        expect(text).not.toMatch(/ssh-keyscan[^|;&\n]*"pinned\.alias\.test"/);
        expect(report.suggestions).toContain(
          `Replace stale host key: ${replaceHostKeyAliasCommand("pinned.alias.test", "127.0.0.1", 56809, "aliased", platform)}`,
        );
      });

      it.each([
        ["reached directly", DIRECT],
        ["reached through a hop", TARGET_VIA_HOP],
        ["with no parseable name", "Host key verification failed.\n"],
      ])("the target's own changed key (%s) keeps the target advice", async (_label, out) => {
        sshOutput = out;
        expect((await checkConnectivity("viahop", undefined, TARGET)).message).toBe(
          `Host key verification failed for viahop. The host key changed (instance recreated?). Fix: ${targetFix()}`,
        );
      });

      it("diagnose() suggestions replace the hop's key, not the target's", async () => {
        sshOutput = HOP;
        const report = await diagnose("viahop");
        // The Known Hosts check's own "Add host key" line is about the target; only the
        // replace/remove lines are under test.
        const joined = report.suggestions.filter((s) => !s.startsWith("Add host key")).join("\n");
        expect(joined).toContain("127.0.0.2");
        expect(joined).not.toContain("127.0.0.1");
        if (platform === "win32") {
          expect(report.suggestions).toContain(`Replace stale host key: ${hopFix()}`);
        } else {
          expect(report.suggestions).toContain('Remove stale host key: ssh-keygen -R "[127.0.0.2]:56810"');
        }
      });

      it("diagnose() suggestions keep the target for the target's own changed key", async () => {
        sshOutput = TARGET_VIA_HOP;
        const joined = (await diagnose("viahop")).suggestions.filter((s) => !s.startsWith("Add host key")).join("\n");
        expect(joined).toContain("127.0.0.1");
        expect(joined).not.toContain("127.0.0.2");
      });
    });

    describe("ssh_test (testConnection)", () => {
      it("a hop's changed key names the hop and replaces the HOP's key", async () => {
        sshOutput = HOP;
        const r = await testConnection("viahop");
        expect(r.status).toBe("error");
        expect(r.message).toContain('"[127.0.0.2]:56810"');
        expect(r.message).toContain(`${KH}:2`);
        expect(r.message).toContain(hopFix());
        expect(r.message).not.toContain(targetFix());
      });

      // `aliased` has `HostKeyAlias pinned.alias.test`, so OpenSSH looks it up under the
      // alias ONLY (sshconnect.c: hostfile_hostname = host_key_alias): a changed key under
      // the alias IS the target's own changed key, not another host's. ssh_test resolves
      // the alias before the probe and keeps its own-target wording -- ssh_known_hosts_fix
      // replaces the alias entry -- consistent with ssh_git_check and diagnose() below,
      // which give the alias remedy (scan the HostName, record under the alias). It used
      // to call this another host's key and advise `ssh-keyscan -H "pinned.alias.test"`,
      // which cannot resolve.
      it("a HostKeyAlias's changed key is the target's own: the ssh_known_hosts_fix wording", async () => {
        sshOutput = ALIAS;
        const r = await testConnection("aliased");
        expect(r.message).toBe(
          "Host key mismatch for aliased. Instance was likely recreated. Fix with ssh_known_hosts_fix.",
        );
        expect(r.message).not.toContain("ProxyJump hop");
      });

      it.each([
        ["reached directly", DIRECT],
        ["reached through a hop", TARGET_VIA_HOP],
      ])("the target's own changed key (%s) keeps the old wording", async (_label, out) => {
        sshOutput = out;
        expect((await testConnection("viahop")).message).toBe(
          "Host key mismatch for viahop. Instance was likely recreated. Fix with ssh_known_hosts_fix.",
        );
      });
    });

    describe("ssh_git_check (checkGitSsh)", () => {
      it("a hop's changed key names the hop and replaces the HOP's key", async () => {
        sshOutput = HOP;
        const r = await checkGitSsh("viahop");
        expect(r.status).toBe("error");
        expect(r.message).toContain('"[127.0.0.2]:56810"');
        expect(r.message).toContain(`${KH}:2`);
        expect(r.message).toContain(hopFix());
        expect(r.message).not.toContain(targetFix());
      });

      // As ssh_test above: the alias is the target's own entry, so the remedy is the
      // same alias replacement diagnose() gives, never ssh-keyscan of the alias.
      it("a HostKeyAlias's changed key is the target's own: the alias remedy diagnose() gives", async () => {
        sshOutput = ALIAS;
        const r = await checkGitSsh("aliased");
        expect(r.message).toBe(
          `Host key verification failed for aliased: the key it presented does not match the one pinned in known_hosts (the key changed, or something is intercepting the connection). Nothing was written to known_hosts. If the change is expected: ${replaceHostKeyAliasCommand("pinned.alias.test", "127.0.0.1", 56809, "aliased", platform)}`,
        );
        expect(r.message).not.toMatch(/ssh-keyscan[^|;&\n]*"pinned\.alias\.test"/);
        const report = await diagnose("aliased");
        expect(report.checks.find((c) => c.name === "Connectivity")?.message).toContain(
          replaceHostKeyAliasCommand("pinned.alias.test", "127.0.0.1", 56809, "aliased", platform),
        );
      });

      it.each([
        ["reached directly", DIRECT],
        ["reached through a hop", TARGET_VIA_HOP],
      ])("the target's own changed key (%s) keeps the target advice", async (_label, out) => {
        sshOutput = out;
        expect((await checkGitSsh("viahop")).message).toBe(
          `Host key verification failed for viahop: the key it presented does not match the one pinned in known_hosts (the key changed, or something is intercepting the connection). Nothing was written to known_hosts. If the change is expected: ${targetFix()}`,
        );
      });
    });
  });
}

describe("diagnose() here never reads the developer's real ~/.ssh", () => {
  it("SSH Keys and SSH Config give the fresh-machine answers on every box", async () => {
    setPlatform("linux");
    sshOutput = HOP;
    const report = await diagnose("viahop");
    expect(report.checks.find((c) => c.name === "SSH Keys")?.message).toContain("~/.ssh directory does not exist");
    expect(report.checks.find((c) => c.name === "SSH Config")?.message).not.toMatch(/^SSH config for/);
  });
});

/** Via ProxyJump, a hop whose own HostKeyAlias `bastion-pin` was pinned: named BARE. */
const HOP_ALIAS =
  banner(HOP_FP, `Offending ED25519 key in ${KH}:3`) +
  "Host key for bastion-pin has changed and you have requested strict checking.\n" +
  "Host key verification failed.\n";

describe("a hop's bare changed name may be its HostKeyAlias", () => {
  for (const platform of ["linux", "win32"] as const) {
    it(`diagnose()'s scan suggestion carries the alias caveat (${platform})`, async () => {
      setPlatform(platform);
      sshOutput = HOP_ALIAS;
      const report = await diagnose("viahop");
      const scan = report.suggestions.filter((s) => /ssh-keyscan[^|;&\n]*"bastion-pin"/.test(s));
      expect(scan.length).toBeGreaterThan(0);
      for (const s of scan) expect(s).toContain('If "bastion-pin" is a HostKeyAlias rather than a reachable host');
    });
  }

  it("a bracketed [host]:port name cannot be an alias, so no caveat", async () => {
    setPlatform("linux");
    sshOutput = HOP;
    const report = await diagnose("viahop");
    expect(report.suggestions.join("\n")).not.toContain("is a HostKeyAlias rather than a reachable host");
  });
});
