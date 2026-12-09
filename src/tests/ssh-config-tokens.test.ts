// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the ${VAR} strings here are literal ssh_config text under test, not templates.
import { EventEmitter } from "node:events";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// What this suite pins
//
//   1. expandSshTokens (ssh-config.ts): OpenSSH's percent tokens and ${ENV} for
//      IdentityFile / IdentityAgent. `ssh -G` prints IdentityFile VERBATIM (measured
//      on OpenSSH 10.6p2 and OpenSSH_for_Windows 9.5p2: `IdentityFile ~/.ssh/%h_%r_key`
//      comes back as `identityfile ~/.ssh/%h_%r_key`), so before the expander the
//      readFileSync failed and a per-host key was silently skipped.
//      The %C vectors below are the hashes those same ssh builds printed for a
//      ControlPath of %C with the same inputs, not this file's reading of the source.
//   2. IdentityAgent: carried from `ssh -G`, with precedence
//      explicit `agent` > IdentityAgent > $SSH_AUTH_SOCK > the Windows pipe.
//      `ssh -G` prints NO identityagent line when the directive is absent, and has
//      already expanded ~ / % / ${} in it (measured on both builds), so the value is
//      used as printed.
//   3. The pool key follows the agent IdentityAgent chose.
// ---------------------------------------------------------------------------

const stubs = vi.hoisted(() => ({
  home: "",
  sshConfig: {} as Record<string, string[]>,
}));

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, homedir: () => stubs.home };
});

vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    runArgs: (cmd: string, args: string[]) => {
      if (cmd === "ssh" && args[0] === "-G") {
        const lines = stubs.sshConfig[args[args.length - 1]];
        return lines ? { stdout: lines.join("\n"), ok: true } : { stdout: "", ok: false };
      }
      return { stdout: "", ok: false };
    },
  });
});

// Only the dial is faked, so the pool's real key derivation runs on resolveConfig's output.
vi.mock("../ssh.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ssh.js")>();
  return { ...actual, connectWithProxy: vi.fn() };
});

const ROOT = mkdtempSync(join(tmpdir(), "ssh-mcp-tokens-"));
const HOME = join(ROOT, "home");
mkdirSync(join(HOME, ".ssh"), { recursive: true });
stubs.home = HOME;

// Keys come from ssh2's own generator (helpers/keys.ts), not a module-level ssh-keygen
// spawn: on a box without ssh-keygen (a minimal CI container) that spawn threw ENOENT at
// import and aborted the whole file with "no tests". Neither key's provenance matters
// here -- one must parse unencrypted, the other must be refused without its passphrase.
const plainKey = join(ROOT, "plain");
writeFileSync(plainKey, ed25519KeyPair().private, { mode: 0o600 });
const encKey = join(ROOT, "enc");
writeFileSync(encKey, ed25519KeyPair({ passphrase: "hunter2" }).private, { mode: 0o600 });

afterAll(() => rmSync(ROOT, { recursive: true, force: true }));

const { expandSshTokens } = await import("../ssh-config.js");
const { clearSshConfigCache, connectWithProxy, formatDiagnostics, resolveConfig } = await import("../ssh.js");
const { ConnectionPool } = await import("../pool.js");

const WINDOWS_AGENT_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";
const realPlatform = process.platform;
const realAuthSock = process.env.SSH_AUTH_SOCK;

function setEnvironment(platform: NodeJS.Platform, authSock?: string) {
  Object.defineProperty(process, "platform", { value: platform, configurable: true });
  if (authSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = authSock;
}

beforeEach(() => {
  clearSshConfigCache();
  stubs.sshConfig = {};
});

afterEach(() => {
  Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
  if (realAuthSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = realAuthSock;
  delete process.env.SSH_MCP_TOKEN_TEST_DIR;
  delete process.env.SSH_MCP_TOKEN_TEST_SOCK;
});

// ---------------------------------------------------------------- the pure expander

const CTX = {
  home: "/home/me",
  localUser: "me",
  localHost: "woods",
  uid: "1000",
  host: "example.com",
  originalHost: "a",
  port: 2222,
  remoteUser: "bob",
  env: { HOME: "/env/home", EMPTY: "" } as Record<string, string | undefined>,
};

describe("expandSshTokens", () => {
  it("expands every OpenSSH IdentityFile/IdentityAgent token", () => {
    expect(expandSshTokens("%d|%u|%l|%L|%i|%h|%n|%p|%r|%k|%j", CTX)).toBe(
      "/home/me|me|woods|woods|1000|example.com|a|2222|bob|a|",
    );
  });

  it("%% is a literal percent and is not re-read as a token", () => {
    expect(expandSshTokens("~/a%%h", CTX)).toBe("~/a%h");
  });

  it("%L is the local hostname up to the first dot, %l the full name", () => {
    expect(expandSshTokens("%l %L", { ...CTX, localHost: "box.corp.example" })).toBe("box.corp.example box");
  });

  it("%k is HostKeyAlias when set, else the host as given", () => {
    expect(expandSshTokens("%k", { ...CTX, hostKeyAlias: "alias1" })).toBe("alias1");
  });

  it("%C is sha1(%l%h%p%r%j), matching what OpenSSH printed for the same inputs", () => {
    // OpenSSH 10.6p2 / Windows 9.5p2: HostName example.com, User bob, Port 2222, host "woods".
    expect(expandSshTokens("%C", CTX)).toBe("073d7ddebd8b9fa8181692475486d8db0e50381e");
    // ProxyJump u1@first:2,u2@second:3 -> %j is "second" (the LAST hop's host), port 22.
    expect(expandSshTokens("%C|%j", { ...CTX, port: 22, jumpHost: "second" })).toBe(
      "e576ded77419ff0fab43b666148568e867e0caa0|second",
    );
  });

  it("expands ${VAR} from the environment, including an empty value", () => {
    expect(expandSshTokens("${HOME}/k${EMPTY}", CTX)).toBe("/env/home/k");
  });

  it("a lone $ is literal", () => {
    expect(expandSshTokens("/a$b", CTX)).toBe("/a$b");
  });

  it.each([
    ["unknown token", "~/.ssh/%z_key"],
    ["trailing lone %", "~/.ssh/key%"],
    ["unset variable", "${SSH_MCP_DEFINITELY_UNSET}/k"],
    ["unterminated ${", "${HOME/k"],
    ["%T is not valid in IdentityFile", "%T"],
  ])("returns null for %s (the candidate is skipped, never thrown)", (_label, input) => {
    expect(expandSshTokens(input, CTX)).toBeNull();
  });
});

// ---------------------------------------------------------------- IdentityFile walk

describe("resolveConfig: IdentityFile tokens", () => {
  it("loads a per-host key named with %h_%r", () => {
    setEnvironment("linux", undefined);
    const keyPath = join(HOME, ".ssh", "db.example.com_deploy_key");
    copyFileSync(plainKey, keyPath);
    stubs.sshConfig["db-alias"] = [
      "hostname db.example.com",
      "user deploy",
      "port 22",
      "identityfile ~/.ssh/%h_%r_key",
    ];
    const r = resolveConfig({ host: "db-alias" });
    expect(r.auth?.keyFile).toBe(keyPath);
    expect(r.connectConfig.privateKey).toEqual(readFileSync(plainKey));
  });

  it("expands ${VAR} in an IdentityFile", () => {
    setEnvironment("linux", undefined);
    process.env.SSH_MCP_TOKEN_TEST_DIR = ROOT;
    stubs.sshConfig["env-host"] = [
      "hostname env-host",
      "user u",
      "port 22",
      "identityfile ${SSH_MCP_TOKEN_TEST_DIR}/plain",
    ];
    // The separator is the config's own `/`, which readFileSync accepts on Windows too.
    expect(resolveConfig({ host: "env-host" }).auth?.keyFile).toBe(`${ROOT}/plain`);
  });

  it("skips a candidate whose CALLER-supplied %r carries a path separator or ..", () => {
    // `IdentityFile ~/.ssh/%r_key` with a username of `../../x` would otherwise read
    // ROOT/x_key -- any local file the caller names -- as a key candidate.
    setEnvironment("linux", undefined);
    const escaped = join(ROOT, "x_key");
    copyFileSync(plainKey, escaped);
    const nested = join(HOME, ".ssh", "a");
    mkdirSync(nested, { recursive: true });
    copyFileSync(plainKey, join(nested, "b_key"));
    stubs.sshConfig["user-key"] = ["hostname user-key", "user deploy", "port 22", "identityfile ~/.ssh/%r_key"];
    for (const username of ["../../x", "a/b", "a\\b", "..", "x..y"]) {
      expect(resolveConfig({ host: "user-key", username }).auth?.keyFile, username).toBeUndefined();
    }
    // An ordinary login still expands, and an ssh_config User is the operator's own text.
    copyFileSync(plainKey, join(HOME, ".ssh", "deploy_key"));
    expect(resolveConfig({ host: "user-key", username: "deploy" }).auth?.keyFile).toBe(
      join(HOME, ".ssh", "deploy_key"),
    );
    stubs.sshConfig["cfg-user"] = ["hostname cfg-user", "user a/b", "port 22", "identityfile ~/.ssh/%r_key"];
    const cfgKey = resolveConfig({ host: "cfg-user" }).auth?.keyFile;
    expect(cfgKey && resolve(cfgKey)).toBe(resolve(nested, "b_key"));
  });

  it("on Windows also skips a CALLER-supplied value carrying ':' (drive-relative path / NTFS stream)", () => {
    // `IdentityFile ~/.ssh/%r` with a username of `C:x` names a drive-relative path, and
    // `deploy_key:s` names an alternate data stream of deploy_key: neither is one path
    // component there. On a real Windows host `deploy_key::$DATA` opens deploy_key's own
    // data, so a regression returns that file rather than undefined.
    setEnvironment("win32", undefined);
    copyFileSync(plainKey, join(HOME, ".ssh", "deploy_key"));
    stubs.sshConfig["colon-user"] = ["hostname colon-user", "user deploy", "port 22", "identityfile ~/.ssh/%r"];
    for (const username of ["deploy_key:s", "C:deploy_key", "deploy_key::$DATA"]) {
      expect(resolveConfig({ host: "colon-user", username }).auth?.keyFile, username).toBeUndefined();
    }
    expect(resolveConfig({ host: "colon-user", username: "deploy_key" }).auth?.keyFile).toBe(
      join(HOME, ".ssh", "deploy_key"),
    );
    // POSIX has no streams or drive-relative paths: a ':' there is an ordinary character.
    if (realPlatform !== "win32") {
      setEnvironment("linux", undefined);
      copyFileSync(plainKey, join(HOME, ".ssh", "a:b"));
      expect(resolveConfig({ host: "colon-user", username: "a:b" }).auth?.keyFile).toBe(join(HOME, ".ssh", "a:b"));
    }
  });

  it("skips a candidate with an unknown token and keeps walking", () => {
    setEnvironment("linux", undefined);
    stubs.sshConfig["bad-token"] = [
      "hostname bad-token",
      "user u",
      "port 22",
      "identityfile ~/.ssh/%z_key",
      `identityfile ${plainKey}`,
    ];
    expect(resolveConfig({ host: "bad-token" }).auth?.keyFile).toBe(plainKey);
  });
});

// ---------------------------------------------------------------- IdentityAgent

describe("resolveConfig: IdentityAgent", () => {
  const lines = (agentLine?: string) => [
    "hostname agent-host.example",
    "user u",
    "port 22",
    ...(agentLine ? [agentLine] : []),
    `identityfile ${encKey}`,
  ];

  it("unset: $SSH_AUTH_SOCK, as before", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines();
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("/tmp/env.sock");
  });

  it("unset on Windows with no SSH_AUTH_SOCK: the OpenSSH pipe, as before", () => {
    setEnvironment("win32", undefined);
    stubs.sshConfig.h = lines();
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe(WINDOWS_AGENT_PIPE);
  });

  it("a path wins over $SSH_AUTH_SOCK", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent /run/user/1000/other.sock");
    const r = resolveConfig({ host: "h" });
    expect(r.connectConfig.agent).toBe("/run/user/1000/other.sock");
    expect(r.auth?.identityAgent).toBe("/run/user/1000/other.sock");
  });

  it("a leading ~ is expanded", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent ~/agent.sock");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe(join(HOME, "agent.sock"));
  });

  it("the value is used as printed: ssh -G already expanded it, so a % is not re-expanded", () => {
    setEnvironment("linux", undefined);
    stubs.sshConfig.h = lines("identityagent /tmp/a%b.sock");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("/tmp/a%b.sock");
  });

  it("none: no agent at all, even on Windows -- and an encrypted key is loaded as in the no-agent case", () => {
    setEnvironment("win32", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent none");
    const r = resolveConfig({ host: "h" });
    expect(r.connectConfig.agent).toBeUndefined();
    // The encrypted-key skip only applies when an agent is offered.
    expect(r.auth?.keyFile).toBe(encKey);
  });

  it("SSH_AUTH_SOCK literal: the environment variable", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent SSH_AUTH_SOCK");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("/tmp/env.sock");
  });

  it("SSH_AUTH_SOCK literal with the variable unset on Windows: the pipe, like Win32-OpenSSH", () => {
    setEnvironment("win32", undefined);
    stubs.sshConfig.h = lines("identityagent SSH_AUTH_SOCK");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe(WINDOWS_AGENT_PIPE);
  });

  it("$VAR: read from that variable (ssh -G leaves this form verbatim)", () => {
    setEnvironment("linux", "/tmp/env.sock");
    process.env.SSH_MCP_TOKEN_TEST_SOCK = "/tmp/var.sock";
    stubs.sshConfig.h = lines("identityagent $SSH_MCP_TOKEN_TEST_SOCK");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("/tmp/var.sock");
  });

  it("$VAR unset: no agent, as OpenSSH does", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent $SSH_MCP_TOKEN_TEST_SOCK");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBeUndefined();
  });

  it("a forward-slash Windows pipe path is passed through for ssh2's pipe detection", () => {
    setEnvironment("win32", undefined);
    stubs.sshConfig.h = lines("identityagent //./pipe/openssh-ssh-agent");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("//./pipe/openssh-ssh-agent");
  });

  it("an MSYS drive path from an MSYS ssh on PATH is converted on Windows", () => {
    setEnvironment("win32", undefined);
    stubs.sshConfig.h = lines("identityagent /c/Users/me/agent.sock");
    expect(resolveConfig({ host: "h" }).connectConfig.agent).toBe("C:/Users/me/agent.sock");
  });

  it("an explicit agent wins over IdentityAgent", () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = lines("identityagent none");
    expect(resolveConfig({ host: "h", agent: "/tmp/explicit.sock" }).connectConfig.agent).toBe("/tmp/explicit.sock");
  });
});

// ---------------------------------------------------------------- diagnostics

describe("auth-failure diagnostics name the IdentityAgent decision", () => {
  it("IdentityAgent none: the offer says so, and the SSH_AUTH_SOCK agent check is not shown", async () => {
    setEnvironment("linux", "/tmp/env.sock");
    stubs.sshConfig.h = ["hostname h", "user u", "port 22", "identityagent none", "identityfile /nonexistent/key"];
    const resolved = resolveConfig({ host: "h" });
    const out = await formatDiagnostics("h", undefined, { kind: "auth", resolved });
    expect(out).toContain(
      '[INFO] Authentication: user "u" at h port 22 offered nothing: no agent and no usable key file was found (agent chosen by IdentityAgent "none" in ssh_config).',
    );
    expect(out).not.toMatch(/SSH Agent/i);
  });

  // `IdentityAgent SSH_AUTH_SOCK` (a common `Host *` line) means the same as no directive:
  // the agent consulted is exactly $SSH_AUTH_SOCK, so its check and "start ssh-agent" fix
  // must still show when the variable is unset -- unlike `none`, which offers no agent.
  it("IdentityAgent SSH_AUTH_SOCK with the variable unset: diagnosed exactly like no directive", async () => {
    setEnvironment("linux", undefined);
    stubs.sshConfig.a = [
      "hostname h",
      "user u",
      "port 22",
      "identityagent SSH_AUTH_SOCK",
      "identityfile /nonexistent/key",
    ];
    stubs.sshConfig.b = ["hostname h", "user u", "port 22", "identityfile /nonexistent/key"];
    const withDirective = resolveConfig({ host: "a" });
    expect(withDirective.auth?.identityAgent).toBeUndefined();
    const outA = await formatDiagnostics("h", undefined, { kind: "auth", resolved: withDirective });
    const outB = await formatDiagnostics("h", undefined, { kind: "auth", resolved: resolveConfig({ host: "b" }) });
    expect(outA).toContain("[ERROR] SSH Agent: SSH_AUTH_SOCK is not set");
    expect(outA).not.toContain("chosen by IdentityAgent");
    expect(outA).toBe(outB);
  });

  it("a forward-slash pipe path is recognised as the Windows OpenSSH agent", async () => {
    setEnvironment("win32", undefined);
    stubs.sshConfig.h = ["hostname h", "user u", "port 22", "identityagent //./pipe/openssh-ssh-agent"];
    const resolved = resolveConfig({ host: "h" });
    const out = await formatDiagnostics("h", undefined, { kind: "auth", resolved });
    expect(out).toContain("the agent at the Windows OpenSSH agent pipe (//./pipe/openssh-ssh-agent)");
  });
});

// ---------------------------------------------------------------- pool key

describe("pool key follows the IdentityAgent-chosen socket", () => {
  it("two aliases of one HostName with different IdentityAgent do not share a connection", async () => {
    setEnvironment("linux", undefined);
    const mocked = vi.mocked(connectWithProxy);
    mocked.mockReset();
    mocked.mockImplementation(async () => {
      const c = new EventEmitter() as any;
      c.end = () => queueMicrotask(() => c.emit("close"));
      return c;
    });
    const base = ["hostname shared.example", "user u", "port 22"];
    stubs.sshConfig["alias-a"] = [...base, "identityagent /tmp/a.sock"];
    stubs.sshConfig["alias-b"] = [...base, "identityagent /tmp/b.sock"];
    const pool = new ConnectionPool();
    try {
      const a = await pool.acquire({ host: "alias-a" });
      pool.release(a);
      const b = await pool.acquire({ host: "alias-b" });
      expect(b).not.toBe(a);
      expect(mocked).toHaveBeenCalledTimes(2);
      pool.release(b);
    } finally {
      pool.drain();
    }
  });
});
