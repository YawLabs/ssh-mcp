import { homedir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// Harness
//
// Everything under test shells out through `runArgs` (diagnose.ts), a thin
// wrapper over `execFileSync`. Mocking `node:child_process` -- rather than the
// wrapper -- keeps the REAL wrapper, the REAL classification and the REAL callers
// in the run; only the subprocess is fake.
//
// The fake records the child ENV as well as argv. That is load-bearing for the
// probeAgent tests: `runArgs` without an `env` option passes NO env (the child
// inherits process.env) and with one passes a full copy, so `call.env ===
// undefined` distinguishes the two, and the copy is the only place probeAgent's
// channel selection is observable at all -- it never shows up in the AgentResult.
// ---------------------------------------------------------------------------

type FakeRun = { stdout?: string; stderr?: string; fail?: boolean };

interface ExecCall {
  cmd: string;
  args: string[];
  /** The child env, present ONLY when the caller passed runArgs an `env` override. */
  env?: Record<string, string>;
  /** The windowsHide option as passed, so the no-console-flash setting is pinned. */
  windowsHide?: boolean;
}

type ExecHandler = (cmd: string, args: string[], env?: Record<string, string>) => FakeRun;

let execHandler: ExecHandler | null = null;
let calls: ExecCall[] = [];

vi.mock("node:child_process", async (importOriginal) => {
  const { withAsyncExecFile } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("node:child_process")>();
  return withAsyncExecFile({
    ...actual,
    execFileSync: (cmd: string, args: string[], opts?: { env?: Record<string, string>; windowsHide?: boolean }) => {
      calls.push({ cmd, args, env: opts?.env, windowsHide: opts?.windowsHide });
      if (!execHandler) {
        throw new Error(`unexpected subprocess in test: ${cmd} ${args.join(" ")}`);
      }
      const r = execHandler(cmd, args, opts?.env);
      if (r.fail) {
        // Shape matches what execFileSync throws: an Error carrying stdout/stderr
        // buffers. runArgs joins the two, which is how ssh's stderr-only output
        // (ssh -T, ssh-add) reaches the classifiers.
        const err = new Error("Command failed") as Error & { stdout?: Buffer; stderr?: Buffer };
        err.stdout = Buffer.from(r.stdout ?? "");
        err.stderr = Buffer.from(r.stderr ?? "");
        throw err;
      }
      return r.stdout ?? "";
    },
  });
});

// ~/.ssh fake. `sshDir` stays null unless a test opts in, so anything that does
// not touch the directory keeps hitting the real filesystem.
//
//   missing     -> existsSync(~/.ssh) is false          (a fresh machine)
//   unreadable  -> the dir exists, readdirSync THROWS   (EACCES / ENOTDIR)
//   files       -> the dir exists and holds these files
//
// `files` is carried by the unreadable state too, so a test can have readdir
// fail while individual existsSync/readFileSync probes still succeed -- which is
// exactly the situation checkSshKeys' catch block falls back to.
type SshDirState =
  | { kind: "missing" }
  | { kind: "unreadable"; error: Error; files: Record<string, string> }
  | { kind: "files"; files: Record<string, string> };

let sshDir: SshDirState | null = null;

/** Every appendFileSync the code under test attempted, and an optional failure to inject. */
let appends: { path: string; data: string }[] = [];
let appendError: Error | null = null;

const posix = (p: unknown) => String(p).replace(/\\/g, "/");
const isSshDir = (p: unknown) => posix(p).endsWith("/.ssh");
const sshChildName = (p: unknown): string | null => {
  const m = posix(p).match(/\/\.ssh\/([^/]+)$/);
  return m ? m[1] : null;
};
const stateFiles = (s: SshDirState): Record<string, string> => (s.kind === "missing" ? {} : s.files);

// Fake descriptors handed out for mocked ~/.ssh files, hoisted so tests can assert every one
// was closed. `notRegular` names entries whose fstat reports something other than a file.
const fdState = vi.hoisted(() => ({ open: new Map<number, string>(), next: 1_000_000, notRegular: new Set<string>() }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const fakeFds = fdState.open;
  return {
    ...actual,
    existsSync: (p: unknown) => {
      if (sshDir) {
        if (isSshDir(p)) return sshDir.kind !== "missing";
        const name = sshChildName(p);
        if (name !== null) return Object.hasOwn(stateFiles(sshDir), name);
      }
      return actual.existsSync(p as string);
    },
    readdirSync: (p: unknown, ...rest: unknown[]) => {
      if (sshDir && isSshDir(p)) {
        if (sshDir.kind === "unreadable") throw sshDir.error;
        return Object.keys(stateFiles(sshDir));
      }
      return (actual.readdirSync as (...a: unknown[]) => unknown)(p, ...rest);
    },
    // listSshKeys opens each candidate once and stats/reads through the descriptor, so a
    // mocked ~/.ssh file gets a fake fd (far above any real one) that maps back to its name.
    openSync: (p: unknown, ...rest: unknown[]) => {
      const name = sshChildName(p);
      if (sshDir && name !== null && Object.hasOwn(stateFiles(sshDir), name)) {
        const fd = fdState.next++;
        fakeFds.set(fd, name);
        return fd;
      }
      return (actual.openSync as (...a: unknown[]) => unknown)(p, ...rest);
    },
    fstatSync: (fd: unknown, ...rest: unknown[]) => {
      const fdName = fakeFds.get(fd as number);
      if (fdName !== undefined) {
        const isFile = !fdState.notRegular.has(fdName);
        return { isFile: () => isFile } as unknown as ReturnType<typeof actual.fstatSync>;
      }
      return (actual.fstatSync as (...a: unknown[]) => unknown)(fd, ...rest);
    },
    closeSync: (fd: unknown) => {
      if (fakeFds.delete(fd as number)) return;
      actual.closeSync(fd as number);
    },
    readFileSync: (p: unknown, ...rest: unknown[]) => {
      const fdName = typeof p === "number" ? fakeFds.get(p) : undefined;
      if (fdName !== undefined && sshDir && Object.hasOwn(stateFiles(sshDir), fdName))
        return stateFiles(sshDir)[fdName];
      const name = sshChildName(p);
      if (sshDir && name !== null && Object.hasOwn(stateFiles(sshDir), name)) return stateFiles(sshDir)[name];
      return (actual.readFileSync as (...a: unknown[]) => unknown)(p, ...rest);
    },
    // ALWAYS stubbed. fixKnownHosts appends to the real ~/.ssh/known_hosts on its
    // success path, and a test must never touch the developer's own file.
    appendFileSync: (path: unknown, data: unknown) => {
      appends.push({ path: posix(path), data: String(data) });
      if (appendError) throw appendError;
    },
  };
});

import {
  checkConnectivity,
  checkKnownHosts,
  checkSshAgent,
  checkSshConfig,
  checkSshKeys,
  defaultKnownHostsFiles,
  diagnose,
  keyscanCommand,
  probeKnownHostsFiles,
  probeSshConnection,
  replaceHostKeyCommand,
  runArgs,
} from "../diagnose.js";
import {
  checkGitSsh,
  configLookup,
  ensureAgent,
  fixKnownHosts,
  killStartedAgent,
  listSshKeysDetailed,
  loadKey,
  testConnection,
} from "../env.js";

// -- process.platform ---------------------------------------------------------
// checkSshAgent's Windows branch and ensureAgent's named-pipe branch are
// platform-exclusive: on any given CI box one of them is unreachable. Both are
// driven explicitly here so BOTH run wherever the suite runs.
const realPlatformDescriptor = Object.getOwnPropertyDescriptor(process, "platform");

function setPlatform(value: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { value, configurable: true });
}

// -- process.env --------------------------------------------------------------
// ensureAgent MUTATES process.env on its spawn path, so a stub that only tracks
// what the test set would not restore it. Snapshot on first touch instead.
const envSnapshot = new Map<string, string | undefined>();

function setEnv(name: string, value: string | undefined): void {
  if (!envSnapshot.has(name)) envSnapshot.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

/** Env var used to prove the child env is a COPY of process.env, not a fresh object. */
const MARKER = "SSH_MCP_COVERAGE_MARKER";

beforeEach(() => {
  calls = [];
  execHandler = null;
  sshDir = null;
  appends = [];
  appendError = null;
});

afterEach(() => {
  execHandler = null;
  sshDir = null;
  // Drain any pid ensureAgent's spawn path recorded, under a spy, so a leaked
  // module-level pid can never reach a real process.kill.
  const killSpy = vi.spyOn(process, "kill").mockImplementation(() => true);
  killStartedAgent();
  killSpy.mockRestore();
  for (const [k, v] of envSnapshot) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  envSnapshot.clear();
  if (realPlatformDescriptor) Object.defineProperty(process, "platform", realPlatformDescriptor);
});

// ===========================================================================
// GAP -- checkGitSsh carries a SECOND, hand-written copy of the probe
// classification that classifySshProbe unified for checkConnectivity /
// testConnection. Nothing pinned it, so it can drift from the unified one (or
// from the providers' real wording) silently. Every branch and every username
// extraction is pinned here against a real provider transcript.
// ===========================================================================

describe("checkGitSsh classifies each provider's real transcript", () => {
  /** `ssh -T` exits 1 even on success and talks on stderr -- that is the shape runArgs sees. */
  function sshSays(text: string, opts: { exitZero?: boolean } = {}): void {
    execHandler = (cmd) => {
      if (cmd !== "ssh") return { fail: true, stderr: `unexpected command ${cmd}` };
      return opts.exitZero ? { stdout: text } : { fail: true, stderr: text };
    };
  }

  const GITHUB = "Hi jeffy! You've successfully authenticated, but GitHub does not provide shell access.";
  const GITLAB = "Welcome to GitLab, @jeff-yaw!";
  const BITBUCKET =
    "PTY allocation request failed on channel 0\n" +
    "logged in as jeffy.\n\n" +
    "You can use git or hg to connect to Bitbucket. Shell access is disabled.";

  describe("success wordings", () => {
    it("reads GitHub's 'Hi <user>!' + 'successfully authenticated'", async () => {
      sshSays(GITHUB);
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("ok");
      expect(r.authenticatedAs).toBe("jeffy");
      expect(r.message).toBe("Git SSH authentication to github.com succeeded as jeffy");
    });

    it("reads GitLab's 'Welcome to GitLab, @<user>!' via the @-form regex", async () => {
      sshSays(GITLAB);
      const r = await checkGitSsh("gitlab.com");
      expect(r.status).toBe("ok");
      // The GitLab transcript never says "successfully authenticated" -- the
      // "Welcome to GitLab" marker is the only thing that makes this a success.
      expect(r.authenticatedAs).toBe("jeff-yaw");
      expect(r.message).toBe("Git SSH authentication to gitlab.com succeeded as jeff-yaw");
    });

    it("reads Bitbucket's 'logged in as <user>.' WITHOUT the sentence-ending period", async () => {
      sshSays(BITBUCKET);
      const r = await checkGitSsh("bitbucket.org");
      expect(r.status).toBe("ok");
      // `(\S+)` runs to the next whitespace and so captures "jeffy."; the trailing
      // punctuation is stripped from the name.
      expect(r.authenticatedAs).toBe("jeffy");
      expect(r.message).toBe("Git SSH authentication to bitbucket.org succeeded as jeffy");
    });

    it("keeps punctuation INSIDE a name, stripping only the trailing run", async () => {
      sshSays("logged in as jeff.yaw.");
      expect((await checkGitSsh("bitbucket.org")).authenticatedAs).toBe("jeff.yaw");
    });

    it("reads a period-less 'logged in as <user>' cleanly", async () => {
      sshSays("logged in as jeffy");
      expect((await checkGitSsh("bitbucket.org")).authenticatedAs).toBe("jeffy");
    });

    it("still reports success when no username can be parsed, with no dangling 'as'", async () => {
      // A GitHub Enterprise / gitolite instance that says the magic words but not "Hi x!".
      sshSays("You have successfully authenticated to this server.");
      const r = await checkGitSsh("ghe.example.test");
      expect(r.status).toBe("ok");
      expect(r.authenticatedAs).toBeUndefined();
      expect(r.message).toBe("Git SSH authentication to ghe.example.test succeeded");
    });

    it("uses the FIRST matching extraction regex: 'Hi <user>!' wins over a later @-form", async () => {
      sshSays("Hi jeffy! You've successfully authenticated. Questions? mail @support!");
      expect((await checkGitSsh("github.com")).authenticatedAs).toBe("jeffy");
    });

    it("does not let an @-form in a banner hijack 'logged in as'", async () => {
      // "logged in as" is tried BEFORE the loose @-regex, so banner text shaped like
      // "@word!" is not mistaken for the username.
      sshSays("Contact @ops-team!\nlogged in as jeffy");
      expect((await checkGitSsh("bitbucket.org")).authenticatedAs).toBe("jeffy");
    });

    it("checks the success wordings BEFORE the failure wordings", async () => {
      // A server that prints a warning alongside the greeting is still a success --
      // the success test is deliberately first.
      sshSays("Permission denied (publickey) for host key check\nHi jeffy! You've successfully authenticated.");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("ok");
      expect(r.authenticatedAs).toBe("jeffy");
    });

    it("accepts a success transcript delivered on a ZERO exit too", async () => {
      sshSays(GITHUB, { exitZero: true });
      expect((await checkGitSsh("github.com")).status).toBe("ok");
    });
  });

  describe("failure wordings", () => {
    it("maps 'Permission denied' to the key-not-loaded / not-registered fix", async () => {
      sshSays("git@github.com: Permission denied (publickey).");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.authenticatedAs).toBeUndefined();
      expect(r.message).toBe(
        "Permission denied for github.com. Either no key is loaded in the agent or your key isn't registered with github.com. Run ssh_key_list to check, then ssh_key_load if needed.",
      );
    });

    it("maps 'Connection refused'", async () => {
      sshSays("ssh: connect to host github.com port 22: Connection refused");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe("Connection refused by github.com. SSH may not be available on this host.");
    });

    it("maps the full 'Connection timed out' spelling", async () => {
      sshSays("ssh: connect to host github.com port 22: Connection timed out");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe("Connection to github.com timed out. Check your network or firewall.");
    });

    it("maps the bare 'timed out' spelling as well", async () => {
      sshSays("ssh_exchange_identification: read: Operation timed out");
      expect((await checkGitSsh("github.com")).message).toBe(
        "Connection to github.com timed out. Check your network or firewall.",
      );
    });

    it("maps 'Could not resolve' to a DNS fix", async () => {
      sshSays("ssh: Could not resolve hostname githu.com: Name or service not known");
      const r = await checkGitSsh("githu.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe('Could not resolve hostname "githu.com". Check DNS or spelling.');
    });

    it("prefers 'Permission denied' over 'Connection refused' when a transcript carries both", async () => {
      sshSays("Connection refused\nPermission denied (publickey).");
      expect((await checkGitSsh("github.com")).message).toContain("Permission denied for github.com");
    });

    it("maps a bare 'Host key verification failed' to a changed key and the replace command", async () => {
      // The check runs with accept-new (the probe's options), so an unknown host is
      // accepted; a bare refusal is a key that differs from the pinned one.
      sshSays("Host key verification failed.");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe(
        `Host key verification failed for github.com: the key it presented does not match the one pinned in known_hosts (the key changed, or something is intercepting the connection). Nothing was written to known_hosts. If the change is expected: ${replaceHostKeyCommand("github.com", 22)}`,
      );
    });

    it("maps a strict-mode unknown-host transcript (host-key-unknown) to the keyscan command", async () => {
      // Under SSH_MCP_STRICT_HOSTKEYS the check runs StrictHostKeyChecking=yes, and ssh
      // names the missing key before the generic last line.
      sshSays(
        "No ED25519 host key is known for github.com and you have requested strict checking.\nHost key verification failed.",
      );
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe(
        `Host key verification failed for github.com: it is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on, so it is refused. To pin it: ${keyscanCommand("github.com", 22)}`,
      );
    });

    it("classifies a changed-key banner as a host-key failure even when auth then fails", async () => {
      sshSays("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\ngit@github.com: Permission denied (publickey).");
      expect((await checkGitSsh("github.com")).message).toContain("Host key verification failed for github.com");
    });

    it("maps runArgs' own kill-on-timeout to the timeout wording", async () => {
      execHandler = () => {
        throw Object.assign(new Error("spawnSync ssh ETIMEDOUT"), { code: "ETIMEDOUT" });
      };
      expect((await checkGitSsh("github.com")).message).toBe(
        "Connection to github.com timed out. Check your network or firewall.",
      );
    });

    it("carries an unrecognised transcript through verbatim instead of guessing", async () => {
      sshSays("kex_exchange_identification: banner line contains invalid characters");
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe(
        "Git SSH check for github.com: kex_exchange_identification: banner line contains invalid characters",
      );
    });

    it("explains an EMPTY transcript as a possibly-dead agent", async () => {
      // A truly silent ssh -- exit 0, nothing on either stream. (A non-zero exit
      // with empty streams is NOT this case: runArgs falls back to the spawn
      // error's own message, so the text is never empty there.)
      sshSays("", { exitZero: true });
      const r = await checkGitSsh("github.com");
      expect(r.status).toBe("error");
      expect(r.message).toBe("Git SSH check for github.com: no response (agent may not be running)");
    });
  });

  describe("invocation", () => {
    // checkGitSsh resolves the target with `ssh -G` (carrying the probe's login) BEFORE
    // the probe: ssh verifies against the known_hosts files ssh -G names for the host,
    // the files the host-key advice works on. So the probe is the SECOND spawn.
    const probe = () => calls.find((c) => c.cmd === "ssh" && c.args[0] !== "-G");

    it("runs `ssh -G -l <user> -- <host>`, then `ssh -T <probe isolation -o flags> -F <cfg> -- <user>@<host>`", async () => {
      // The probe's known_hosts isolation, pinned in full by gitcheck-isolation.test.ts.
      sshSays(GITHUB);
      await checkGitSsh("github.com");
      expect(calls).toHaveLength(2);
      expect(calls[0]).toMatchObject({ cmd: "ssh", args: ["-G", "-l", "git", "--", "github.com"] });
      expect(calls[1].cmd).toBe("ssh");
      const args = calls[1].args;
      expect(args[0]).toBe("-T");
      expect(args).toEqual(expect.arrayContaining(["ConnectTimeout=5", "BatchMode=yes", "UpdateHostKeys=no", "-F"]));
      expect(args.slice(-2)).toEqual(["--", "git@github.com"]);
    });

    it("rejects a user that ssh would parse as an option, BEFORE spawning ssh", async () => {
      execHandler = () => ({ stdout: "should not run" });
      const r = await checkGitSsh("github.com", "-oProxyCommand=touch /tmp/x");
      expect(r).toEqual({ status: "error", message: 'Invalid user: "-oProxyCommand=touch /tmp/x"' });
      expect(calls).toHaveLength(0);
    });

    it("rejects a user carrying characters outside the git-user set", async () => {
      execHandler = () => ({ stdout: "should not run" });
      expect((await checkGitSsh("github.com", "git user")).status).toBe("error");
      expect((await checkGitSsh("github.com", "")).status).toBe("error");
      expect(calls).toHaveLength(0);
    });

    it("still accepts ordinary users with dots, underscores and inner hyphens", async () => {
      sshSays(GITLAB);
      await checkGitSsh("gitlab.example.test", "git_lab-user.1");
      expect(probe()?.args.at(-1)).toBe("git_lab-user.1@gitlab.example.test");
    });

    it("passes a non-default user and host through to the ssh target", async () => {
      sshSays(GITLAB);
      await checkGitSsh("gitlab.example.test", "gitolite");
      expect(probe()?.args.at(-1)).toBe("gitolite@gitlab.example.test");
    });

    it("rejects an invalid hostname BEFORE spawning ssh", async () => {
      execHandler = () => ({ stdout: "should not run" });
      const r = await checkGitSsh("github.com; whoami");
      expect(r.status).toBe("error");
      expect(r.message).toBe('Invalid hostname: "github.com; whoami"');
      expect(calls).toHaveLength(0);
    });
  });
});

// ===========================================================================
// GAP -- listSshKeys' fingerprint correlation.
//
// `loadedInAgent` is the entire point of ssh_key_list: it is what stops the
// agent from telling an operator to load a key that is already loaded. It is
// computed by matching each key's `ssh-keygen -lf` fingerprint against the set
// parsed out of `ssh-add -l`, and a regression there flips EVERY key to "not
// loaded" while the tool still reports success.
// ===========================================================================

const OPENSSH_PRIV = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";

const nameOf = (p: string) => posix(p).split("/").pop() as string;

/**
 * Routes the two subprocesses a ~/.ssh scan makes:
 *   ssh-add   -l              -> the agent's loaded set
 *   ssh-keygen -lf <path>     -> one key's fingerprint AND its authoritative type
 * Anything unrouted fails loudly rather than silently answering.
 *
 * SSH_AUTH_SOCK is pinned to a fake Unix socket so the agent probe is issued on
 * every platform: the scan asks the channel ensureAgent would pick, and with no
 * SSH_AUTH_SOCK on a non-Windows box there is no channel to ask at all.
 */
function scanWith(opts: { agent?: FakeRun; fingerprint?: (name: string) => FakeRun }): void {
  setEnv("SSH_AUTH_SOCK", "/tmp/scan-agent.sock");
  execHandler = (cmd, args) => {
    if (cmd === "ssh-add" && args[0] === "-l") {
      return opts.agent ?? { fail: true, stderr: "Error connecting to agent: No such file or directory" };
    }
    if (cmd === "ssh-keygen" && args[0] === "-lf") {
      return opts.fingerprint?.(nameOf(args[1])) ?? { fail: true, stderr: "no fingerprint fixture" };
    }
    return { fail: true, stderr: `unexpected subprocess: ${cmd} ${args.join(" ")}` };
  };
}

describe("listSshKeys reads each candidate through one descriptor", () => {
  afterEach(() => {
    fdState.notRegular.clear();
  });

  it("skips an entry that fstat reports is not a regular file", async () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV, sockdir: OPENSSH_PRIV } };
    fdState.notRegular.add("sockdir");
    scanWith({
      agent: { stdout: "The agent has no identities." },
      fingerprint: () => ({ stdout: "256 SHA256:A x (ED25519)" }),
    });
    expect((await listSshKeysDetailed()).keys.map((k) => k.name)).toEqual(["id_ed25519"]);
  });

  it("closes every descriptor it opens: kept key, non-key file, and non-regular entry alike", async () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV, notes: "just some text", sockdir: OPENSSH_PRIV } };
    fdState.notRegular.add("sockdir");
    scanWith({
      agent: { stdout: "The agent has no identities." },
      fingerprint: () => ({ stdout: "256 SHA256:A x (ED25519)" }),
    });
    const before = fdState.next;
    await listSshKeysDetailed();
    expect(fdState.next - before).toBe(3); // one open per candidate...
    expect(fdState.open.size).toBe(0); // ...and every one closed again
  });
});

describe("listSshKeys correlates ssh-keygen fingerprints against the ssh-add set", () => {
  const FILES = { id_ed25519: OPENSSH_PRIV, work_rsa: OPENSSH_PRIV };

  /** One agent line per loaded key, in `ssh-add -l` shape. */
  const agentHolding = (...lines: string[]): FakeRun => ({ stdout: lines.join("\n") });

  beforeEach(() => {
    sshDir = { kind: "files", files: FILES };
  });

  it("marks only the key whose fingerprint the agent actually holds", async () => {
    scanWith({
      agent: agentHolding("256 SHA256:LOADEDaaa jeff@box (ED25519)"),
      fingerprint: (name) =>
        name === "id_ed25519"
          ? { stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }
          : { stdout: "3072 SHA256:OTHERbbb jeff@box (RSA)" },
    });

    const keys = (await listSshKeysDetailed()).keys;
    expect(keys.map((k) => [k.name, k.fingerprint, k.loadedInAgent])).toEqual([
      ["id_ed25519", "SHA256:LOADEDaaa", true],
      ["work_rsa", "SHA256:OTHERbbb", false],
    ]);
  });

  it("requires an EXACT fingerprint match, not a prefix or substring", async () => {
    // The agent's entry is one character longer than the key's. A `.includes()`
    // style correlation would call this loaded; set membership must not.
    scanWith({
      agent: agentHolding("256 SHA256:LOADEDaaaX jeff@box (ED25519)"),
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    expect((await listSshKeysDetailed()).keys.every((k) => k.loadedInAgent === false)).toBe(true);
  });

  it("treats 'The agent has no identities' as an EMPTY loaded set, not as key data", async () => {
    // Without the guard, "The agent has no identities." is parsed for a `\S+:\S+`
    // token like any other line -- there is none here, but the guard is what makes
    // that safe by construction rather than by luck.
    scanWith({
      agent: { stdout: "The agent has no identities." },
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    const keys = (await listSshKeysDetailed()).keys;
    expect(keys.map((k) => k.loadedInAgent)).toEqual([false, false]);
    // The fingerprints themselves are still reported -- only the correlation is empty.
    expect(keys.map((k) => k.fingerprint)).toEqual(["SHA256:LOADEDaaa", "SHA256:LOADEDaaa"]);
  });

  it("also honours the short 'no identities' spelling", async () => {
    scanWith({
      agent: { stdout: "no identities" },
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    expect((await listSshKeysDetailed()).keys.map((k) => k.loadedInAgent)).toEqual([false, false]);
  });

  it("reports every key as not-loaded when the agent probe itself fails", async () => {
    scanWith({
      agent: { fail: true, stderr: "Could not open a connection to your authentication agent." },
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    expect((await listSshKeysDetailed()).keys.map((k) => k.loadedInAgent)).toEqual([false, false]);
  });

  it("leaves fingerprint undefined and loadedInAgent false when ssh-keygen -lf fails for one key", async () => {
    scanWith({
      agent: agentHolding("256 SHA256:LOADEDaaa jeff@box (ED25519)"),
      fingerprint: (name) =>
        name === "id_ed25519"
          ? { stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }
          : { fail: true, stderr: "work_rsa is not a public key file." },
    });
    const [ed, rsa] = (await listSshKeysDetailed()).keys;
    expect(ed.loadedInAgent).toBe(true);
    expect(rsa.fingerprint).toBeUndefined();
    expect(rsa.loadedInAgent).toBe(false);
  });

  it("extracts the FIRST colon-bearing token, so a Windows path in the line cannot win", async () => {
    // `ssh-keygen -lf C:\Users\jeff\.ssh\id_ed25519` echoes that path back, and
    // "C:\Users\jeff\.ssh\id_ed25519" is itself a `\S+:\S+` token. Anchoring on the
    // first match keeps the fingerprint -- taking the last would correlate paths.
    const line = "256 SHA256:LOADEDaaa C:\\Users\\jeff\\.ssh\\id_ed25519 (ED25519)";
    scanWith({ agent: agentHolding(line), fingerprint: () => ({ stdout: line }) });
    const keys = (await listSshKeysDetailed()).keys;
    expect(keys[0].fingerprint).toBe("SHA256:LOADEDaaa");
    expect(keys.map((k) => k.loadedInAgent)).toEqual([true, true]);
  });

  it("correlates MD5-style fingerprints (`ssh-add -E md5`) as happily as SHA256", async () => {
    const md5 = "2048 f0:cd:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee jeff@box (RSA)";
    scanWith({ agent: agentHolding(md5), fingerprint: () => ({ stdout: md5 }) });
    const keys = (await listSshKeysDetailed()).keys;
    expect(keys[0].fingerprint).toBe("f0:cd:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee");
    expect(keys[0].loadedInAgent).toBe(true);
  });

  it("builds the loaded set from EVERY agent line, not just the first", async () => {
    scanWith({
      agent: agentHolding("256 SHA256:FIRSTaaa a@box (ED25519)", "3072 SHA256:SECONDbb b@box (RSA)"),
      fingerprint: (name) =>
        name === "id_ed25519"
          ? { stdout: "256 SHA256:FIRSTaaa a@box (ED25519)" }
          : { stdout: "3072 SHA256:SECONDbb b@box (RSA)" },
    });
    expect((await listSshKeysDetailed()).keys.map((k) => k.loadedInAgent)).toEqual([true, true]);
  });

  it("queries the agent ONCE for the whole scan, not once per key", async () => {
    scanWith({
      agent: agentHolding("256 SHA256:LOADEDaaa jeff@box (ED25519)"),
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    await listSshKeysDetailed();
    expect(calls.filter((c) => c.cmd === "ssh-add").length).toBe(1);
    expect(calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-lf").length).toBe(2);
  });

  it("fingerprints each key by its FULL path, not its bare name", async () => {
    scanWith({
      agent: { stdout: "The agent has no identities." },
      fingerprint: () => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }),
    });
    await listSshKeysDetailed();
    const fpCalls = calls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-lf");
    expect(fpCalls.map((c) => c.args[1])).toEqual([
      join(homedir(), ".ssh", "id_ed25519"),
      join(homedir(), ".ssh", "work_rsa"),
    ]);
  });
});

// ===========================================================================
// GAP -- key type detection (keyTypeFromFingerprint, then guessKeyType).
//
// Modern ssh-keygen wraps ed25519 -- the DEFAULT key type since OpenSSH 8.5 --
// in the generic `OPENSSH PRIVATE KEY` banner, which none of the type-specific
// PEM banners match. The trailing `(TYPE)` of the one `ssh-keygen -lf` call is
// therefore the primary answer; the .pub, PEM-banner and filename-token guesses
// run only when ssh-keygen could not answer.
// ===========================================================================

describe("key type detection", () => {
  /** ssh-keygen could not answer: the fallback guesses are all that is left. */
  const KEYGEN_FAILS: FakeRun = { fail: true, stderr: "invalid format" };

  /**
   * Scans a ~/.ssh holding exactly `files` and returns the first key found.
   * `fingerprint` is what `ssh-keygen -lf` answers; it defaults to FAILING so the
   * fallback tests below exercise the guesses, not ssh-keygen's answer.
   */
  async function firstKey(files: Record<string, string>, fingerprint: FakeRun = KEYGEN_FAILS) {
    sshDir = { kind: "files", files };
    scanWith({ agent: { stdout: "The agent has no identities." }, fingerprint: () => fingerprint });
    const keys = (await listSshKeysDetailed()).keys;
    expect(keys).toHaveLength(1);
    return keys[0];
  }

  describe("ssh-keygen's own (TYPE) is the primary answer", () => {
    it("beats a misleading filename: an ed25519 key named `universal_deploy` is not rsa", async () => {
      // The old substring test read "rsa" out of "univeRSAl" and never asked ssh-keygen.
      expect(
        (await firstKey({ universal_deploy: OPENSSH_PRIV }, { stdout: "256 SHA256:x jeff@box (ED25519)" })).type,
      ).toBe("ed25519");
    });

    it("ranks ssh-keygen's answer above the .pub sniff and the filename", async () => {
      // The fake answers ED25519 while the filename and .pub both say rsa. (Real
      // ssh-keygen reads the .pub itself when present; this pins the PRECEDENCE in
      // listSshKeysDetailed, not ssh-keygen's own lookup order.)
      expect(
        (
          await firstKey(
            { id_rsa: OPENSSH_PRIV, "id_rsa.pub": "ssh-rsa AAAAB3NzaC1yc2E jeff@box" },
            { stdout: "256 SHA256:x jeff@box (ED25519)" },
          )
        ).type,
      ).toBe("ed25519");
    });

    it("spawns ssh-keygen ONCE per key -- the fingerprint call also yields the type", async () => {
      await firstKey({ id_default: OPENSSH_PRIV }, { stdout: "256 SHA256:FPaaa jeff@box (ED25519)" });
      const keygenCalls = calls.filter((c) => c.cmd === "ssh-keygen");
      expect(keygenCalls.map((c) => c.args)).toEqual([["-lf", join(homedir(), ".ssh", "id_default")]]);
    });

    it("lowercases the trailing (ED25519) that ssh-keygen prints", async () => {
      expect(
        (await firstKey({ id_default: OPENSSH_PRIV }, { stdout: "256 SHA256:FPaaa jeff@box (ED25519)" })).type,
      ).toBe("ed25519");
    });

    it("handles a hyphenated type such as (ED25519-SK)", async () => {
      expect(
        (await firstKey({ id_default: OPENSSH_PRIV }, { stdout: "256 SHA256:FPaaa jeff@box (ED25519-SK)" })).type,
      ).toBe("ed25519-sk");
    });

    it("finds the type on the LAST line when ssh-keygen prints a preamble", async () => {
      expect(
        (
          await firstKey(
            { id_default: OPENSSH_PRIV },
            { stdout: "Warning: (deprecated) option ignored\n256 SHA256:FPaaa jeff@box (ED25519)" },
          )
        ).type,
      ).toBe("ed25519");
    });

    it("falls back to the guesses when ssh-keygen prints no parenthesised type", async () => {
      const key = await firstKey(
        { legacy_pem_a: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n" },
        { stdout: "2048 SHA256:x" },
      );
      expect(key.type).toBe("rsa");
      // The fingerprint itself is still reported.
      expect(key.fingerprint).toBe("SHA256:x");
    });
  });

  describe("fallback: the .pub sniff comes first", () => {
    it("reads ed25519 out of the public half", async () => {
      expect((await firstKey({ mykey: OPENSSH_PRIV, "mykey.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1 jeff@box" })).type).toBe(
        "ed25519",
      );
    });

    it("reads rsa out of the public half", async () => {
      expect((await firstKey({ mykey: OPENSSH_PRIV, "mykey.pub": "ssh-rsa AAAAB3NzaC1yc2E jeff@box" })).type).toBe(
        "rsa",
      );
    });

    it("reads ecdsa out of the public half", async () => {
      expect(
        (await firstKey({ mykey: OPENSSH_PRIV, "mykey.pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNh jeff@box" })).type,
      ).toBe("ecdsa");
    });

    it("reads dsa out of the public half", async () => {
      expect((await firstKey({ mykey: OPENSSH_PRIV, "mykey.pub": "ssh-dss AAAAB3NzaC1kc3M jeff@box" })).type).toBe(
        "dsa",
      );
    });

    it("beats the filename: an id_rsa holding an ed25519 key is reported as ed25519", async () => {
      expect(
        (await firstKey({ id_rsa: OPENSSH_PRIV, "id_rsa.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1 jeff@box" })).type,
      ).toBe("ed25519");
    });

    it("beats the PEM banner and the filename", async () => {
      expect(
        (
          await firstKey({
            id_rsa: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
            "id_rsa.pub": "ssh-ed25519 AAAAC3 jeff@box",
          })
        ).type,
      ).toBe("ed25519");
    });
  });

  describe("fallback: PEM banners in the file content", () => {
    it("maps RSA PRIVATE KEY to rsa", async () => {
      expect((await firstKey({ legacy_pem_a: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n" })).type).toBe("rsa");
    });

    it("maps EC PRIVATE KEY to ecdsa (not 'ec')", async () => {
      expect((await firstKey({ legacy_pem_b: "-----BEGIN EC PRIVATE KEY-----\nMHcC\n" })).type).toBe("ecdsa");
    });

    it("maps DSA PRIVATE KEY to dsa", async () => {
      expect((await firstKey({ legacy_pem_c: "-----BEGIN DSA PRIVATE KEY-----\nMIIB\n" })).type).toBe("dsa");
    });

    it("beats the filename: an RSA PEM key named id_ed25519 is rsa", async () => {
      expect((await firstKey({ id_ed25519: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n" })).type).toBe("rsa");
    });
  });

  describe("fallback: filename tokens, last", () => {
    it("infers ed25519", async () => {
      expect((await firstKey({ id_ed25519: OPENSSH_PRIV })).type).toBe("ed25519");
    });

    it("infers rsa", async () => {
      expect((await firstKey({ id_rsa: OPENSSH_PRIV })).type).toBe("rsa");
    });

    it("infers ecdsa, not dsa", async () => {
      expect((await firstKey({ id_ecdsa: OPENSSH_PRIV })).type).toBe("ecdsa");
    });

    it("infers dsa from a whole token", async () => {
      expect((await firstKey({ legacy_dsa_key: OPENSSH_PRIV })).type).toBe("dsa");
    });

    it("does NOT read a type out of the middle of a word", async () => {
      // "universal" contains "rsa"; a substring test labelled this key rsa.
      expect((await firstKey({ universal_deploy: OPENSSH_PRIV })).type).toBe("unknown");
    });

    it("leaves an OPENSSH key with a neutral name and no ssh-keygen answer as 'unknown'", async () => {
      expect((await firstKey({ id_default: OPENSSH_PRIV })).type).toBe("unknown");
    });

    it("leaves an unrecognised PKCS#8 banner as 'unknown'", async () => {
      expect((await firstKey({ pkcs8_blob: "-----BEGIN PRIVATE KEY-----\nMIIE\n" })).type).toBe("unknown");
    });
  });
});

// ===========================================================================
// GAP -- probeAgent's channel selection.
//
// A `\\.\pipe\` socket must be probed with SSH_AUTH_SOCK DELETED from the child
// env (Windows ssh-add only reaches the OpenSSH agent's named pipe when no
// SSH_AUTH_SOCK is present), while a Unix socket must be probed with
// SSH_AUTH_SOCK SET to the socket the caller asked about. That is the documented
// fix that lets a Windows box carrying a stale WSL-style SSH_AUTH_SOCK still
// reach its named-pipe agent -- and it is invisible in the returned AgentResult,
// so only the CHILD ENV can catch a regression.
// ===========================================================================

const NAMED_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";

/** The child env of the nth recorded subprocess. Fails loudly if none was passed. */
function childEnv(index: number): Record<string, string> {
  const env = calls[index]?.env;
  if (!env) throw new Error(`call ${index} was made WITHOUT an explicit child env`);
  return env;
}

describe("probeAgent picks the right channel for the socket it was given", () => {
  beforeEach(() => {
    setEnv(MARKER, "kept");
  });

  it("SETS SSH_AUTH_SOCK for a Unix socket, on top of a full copy of process.env", async () => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/real-agent.sock");
    execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });

    const r = await ensureAgent();
    expect(r.reachable).toBe(true);
    expect(r.socket).toBe("/tmp/real-agent.sock");

    const env = childEnv(0);
    expect(env.SSH_AUTH_SOCK).toBe("/tmp/real-agent.sock");
    // Merged on top of process.env, not a fresh object -- ssh-add needs PATH etc.
    expect(env[MARKER]).toBe("kept");
    expect(Object.keys(env).length).toBeGreaterThan(2);
  });

  it("DELETES SSH_AUTH_SOCK for the Windows named pipe, even when the parent has a stale one", async () => {
    setPlatform("win32");
    // The exact situation the fall-through exists for: a leftover WSL-style socket
    // that no Windows agent is listening on.
    setEnv("SSH_AUTH_SOCK", "/mnt/wsl/ssh-agent.sock");
    execHandler = (_cmd, _args, env) => {
      if (env && Object.hasOwn(env, "SSH_AUTH_SOCK")) {
        return { fail: true, stderr: "Error connecting to agent: No such file or directory" };
      }
      return { stdout: "256 SHA256:AAA jeff@box (ED25519)" };
    };

    const r = await ensureAgent();
    expect(r.reachable).toBe(true);
    expect(r.socket).toBe(NAMED_PIPE);
    // The pipe answered, but connections still try the stale SSH_AUTH_SOCK first
    // (resolveConfig, ssh.ts), so success alone would mislead: the caveat says so.
    expect(r.message).toMatch(/^Windows OpenSSH agent running with 1 key\(s\) loaded Note: SSH_AUTH_SOCK is set to /);
    expect(r.message).toContain('"/mnt/wsl/ssh-agent.sock", where no agent answers');
    expect(r.message).toContain("connections use SSH_AUTH_SOCK first");
    expect(r.message).toContain("Unset SSH_AUTH_SOCK");

    // First probe: the stale socket, passed through as-is.
    expect(childEnv(0).SSH_AUTH_SOCK).toBe("/mnt/wsl/ssh-agent.sock");
    // Second probe: the named pipe, with SSH_AUTH_SOCK removed -- not merely absent
    // from an override map, actually deleted from the inherited copy.
    const pipeEnv = childEnv(1);
    expect(Object.hasOwn(pipeEnv, "SSH_AUTH_SOCK")).toBe(false);
    expect(pipeEnv[MARKER]).toBe("kept");
  });

  it("probes the named pipe on win32 even with NO SSH_AUTH_SOCK at all", async () => {
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", undefined);
    execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });

    const r = await ensureAgent();
    expect(r.socket).toBe(NAMED_PIPE);
    expect(r.message).toBe("Windows OpenSSH agent running with 1 key(s) loaded");
    expect(calls).toHaveLength(1);
    expect(Object.hasOwn(childEnv(0), "SSH_AUTH_SOCK")).toBe(false);
  });

  it("passes a CUSTOM named pipe through as SSH_AUTH_SOCK instead of swapping in the default one", async () => {
    // A pageant bridge / gpg-agent / password-manager pipe. Only the default
    // openssh-ssh-agent pipe is reached by unsetting SSH_AUTH_SOCK; deleting a custom
    // one probed the default agent and reported ITS keys under the custom socket.
    setPlatform("win32");
    const custom = "\\\\.\\pipe\\pageant.jeff.sock";
    setEnv("SSH_AUTH_SOCK", custom);
    execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });

    const r = await ensureAgent();
    expect(r.socket).toBe(custom);
    expect(childEnv(0).SSH_AUTH_SOCK).toBe(custom);
  });

  it("still unsets SSH_AUTH_SOCK when it names the default pipe in another letter case", async () => {
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", "\\\\.\\PIPE\\OpenSSH-SSH-Agent");
    execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });

    await ensureAgent();
    expect(Object.hasOwn(childEnv(0), "SSH_AUTH_SOCK")).toBe(false);
  });

  it("counts every ssh-add line as a loaded key", async () => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/real-agent.sock");
    execHandler = () => ({ stdout: "256 SHA256:AAA a@box (ED25519)\n3072 SHA256:BBB b@box (RSA)\n" });

    const r = await ensureAgent();
    expect(r.keys).toEqual(["256 SHA256:AAA a@box (ED25519)", "3072 SHA256:BBB b@box (RSA)"]);
    expect(r.message).toBe("ssh-agent running with 2 key(s) loaded");
    expect(r.started).toBe(false);
  });

  it("treats 'no identities' as REACHABLE with zero keys and stops looking for another channel", async () => {
    // win32 deliberately: a reachable-but-empty agent on the SSH_AUTH_SOCK channel
    // must NOT fall through to the named pipe, or an empty agent would be reported
    // as the Windows one.
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", "/tmp/empty-agent.sock");
    execHandler = () => ({ fail: true, stderr: "The agent has no identities." });

    const r = await ensureAgent();
    expect(r.reachable).toBe(true);
    expect(r.keys).toEqual([]);
    expect(r.socket).toBe("/tmp/empty-agent.sock");
    expect(r.message).toBe("ssh-agent running but no keys loaded. Use ssh_key_load to add one.");
    expect(calls).toHaveLength(1);
  });

  it("reports the Windows remedy -- and spawns NO ssh-agent -- when no channel answers", async () => {
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", "/mnt/wsl/ssh-agent.sock");
    execHandler = () => ({ fail: true, stderr: "Error connecting to agent: No such file or directory" });

    const r = await ensureAgent();
    expect(r.running).toBe(false);
    expect(r.reachable).toBe(false);
    expect(r.message).toContain("Windows OpenSSH agent not running");
    expect(r.message).toContain("Start-Service ssh-agent");
    // The `ssh-agent -s` spawn is skipped on win32 on purpose: it would orphan a
    // process whose socket the rest of the stack cannot reach.
    expect(calls.some((c) => c.cmd === "ssh-agent")).toBe(false);
  });
});

describe("follow-up ssh-add calls use the channel ensureAgent validated", () => {
  // Windows + a stale WSL / Git Bash SSH_AUTH_SOCK: ensureAgent reaches the named
  // pipe with SSH_AUTH_SOCK deleted from the CHILD env, but process.env keeps the
  // stale value. Windows ssh-add honours it ("Error connecting to agent"), so a
  // follow-up ssh-add that inherits process.env talks to nothing.
  const STALE = "/mnt/wsl/ssh-agent.sock";

  beforeEach(() => {
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", STALE);
  });

  /** Any ssh-add that would see the stale socket fails, as the real one does. */
  function staleSockFails(answer: (args: string[]) => FakeRun): void {
    execHandler = (cmd, args, env) => {
      const sock = env ? env.SSH_AUTH_SOCK : process.env.SSH_AUTH_SOCK;
      if (cmd === "ssh-add" && sock === STALE) {
        return { fail: true, stderr: "Error connecting to agent: No such file or directory" };
      }
      return answer(args);
    };
  }

  it("loadKey runs `ssh-add <key>` with SSH_AUTH_SOCK unset, i.e. against the named pipe", async () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    staleSockFails((args) =>
      args[0] === "-l" ? { stdout: "The agent has no identities." } : { stdout: "Identity added" },
    );

    const r = await loadKey("~/.ssh/id_ed25519");

    // Loaded into the pipe's agent, which ssh_exec will not reach while the stale
    // SSH_AUTH_SOCK is set, so the success message carries the same caveat.
    expect(r.status).toBe("ok");
    expect(r.message).toMatch(/^Key loaded: .*id_ed25519\. Note: SSH_AUTH_SOCK is set to /);
    expect(r.message).toContain(`Key loaded: ${join(homedir(), ".ssh", "id_ed25519")}.`);
    expect(r.message).toContain("connections use SSH_AUTH_SOCK first");
    expect(r.message).toContain("Unset SSH_AUTH_SOCK");
    const load = calls.find((c) => c.cmd === "ssh-add" && c.args[0] !== "-l");
    expect(load?.env).toBeDefined();
    expect(Object.hasOwn(load?.env ?? {}, "SSH_AUTH_SOCK")).toBe(false);
  });

  it("listSshKeys marks keys loaded from the named pipe's answer, not the stale socket's", async () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    // `ssh-add -l` (via the pipe) and `ssh-keygen -lf` both report the same key.
    staleSockFails(() => ({ stdout: "256 SHA256:LOADEDaaa jeff@box (ED25519)" }));

    expect((await listSshKeysDetailed()).keys.map((k) => k.loadedInAgent)).toEqual([true]);
  });

  it("loadKey adds no caveat on win32 when the named pipe is reached with no SSH_AUTH_SOCK set", async () => {
    setEnv("SSH_AUTH_SOCK", undefined);
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    execHandler = () => ({ stdout: "Identity added" });

    expect(await loadKey("~/.ssh/id_ed25519")).toEqual({
      status: "ok",
      message: `Key loaded: ${join(homedir(), ".ssh", "id_ed25519")}`,
    });
  });

  it("loadKey passes a Unix socket through unchanged when that socket is the live one", async () => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/live.sock");
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    execHandler = () => ({ stdout: "Identity added" });

    expect((await loadKey("~/.ssh/id_ed25519")).message).toBe(`Key loaded: ${join(homedir(), ".ssh", "id_ed25519")}`);
    const load = calls.find((c) => c.cmd === "ssh-add" && c.args[0] !== "-l");
    expect(load?.env?.SSH_AUTH_SOCK).toBe("/tmp/live.sock");
  });
});

// ===========================================================================
// GAP -- ensureAgent's Unix spawn path and killStartedAgent.
//
// index.ts calls killStartedAgent() on BOTH the signal path and the exit path
// specifically so a server run that spawned its own agent does not leave a
// daemon behind. Nothing verified that the pid is captured in the first place,
// nor that kill is actually issued for it.
// ===========================================================================

describe("ensureAgent spawns an agent on Unix and killStartedAgent reaps it", () => {
  const SOCK = "/tmp/ssh-abc123/agent.4242";
  const AGENT_OUT =
    `SSH_AUTH_SOCK=${SOCK}; export SSH_AUTH_SOCK;\n` +
    "SSH_AGENT_PID=4242; export SSH_AGENT_PID;\n" +
    "echo Agent pid 4242;";

  /** Pids handed to process.kill while the fake below is installed. */
  const killed: number[] = [];
  let killError: Error | null = null;
  let realKill: typeof process.kill;

  beforeEach(() => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", undefined);
    setEnv("SSH_AGENT_PID", undefined);
    killed.length = 0;
    killError = null;
    realKill = process.kill;
    process.kill = ((pid: number) => {
      killed.push(pid);
      if (killError) throw killError;
      return true;
    }) as typeof process.kill;
  });

  afterEach(() => {
    // Drain the module-level pid while the fake is still installed, so no test can
    // leak a recorded pid into a real process.kill.
    killStartedAgent();
    process.kill = realKill;
  });

  /** `ssh-agent -s` answers with `out`; everything else fails. */
  function agentSpawns(out: FakeRun): void {
    execHandler = (cmd, args) => {
      if (cmd === "ssh-agent" && args[0] === "-s") return out;
      return { fail: true, stderr: "Could not open a connection to your authentication agent." };
    };
  }

  it("parses SSH_AUTH_SOCK and SSH_AGENT_PID out of the Bourne-shell output", async () => {
    agentSpawns({ stdout: AGENT_OUT });

    const r = await ensureAgent();
    expect(r.started).toBe(true);
    expect(r.running).toBe(true);
    expect(r.reachable).toBe(true);
    expect(r.socket).toBe(SOCK);
    expect(r.env).toEqual({ SSH_AUTH_SOCK: SOCK, SSH_AGENT_PID: "4242" });
    expect(r.keys).toEqual([]);
    expect(r.message).toContain("Started new ssh-agent scoped to the ssh-mcp server process.");
  });

  it("exports the spawned agent into process.env so later ssh-add calls reach it", async () => {
    agentSpawns({ stdout: AGENT_OUT });
    await ensureAgent();
    expect(process.env.SSH_AUTH_SOCK).toBe(SOCK);
    expect(process.env.SSH_AGENT_PID).toBe("4242");
  });

  it("does not probe an agent at all when SSH_AUTH_SOCK is unset -- it goes straight to the spawn", async () => {
    agentSpawns({ stdout: AGENT_OUT });
    await ensureAgent();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ cmd: "ssh-agent", args: ["-s"] });
  });

  it("falls through to the spawn when a SET SSH_AUTH_SOCK turns out to be dead", async () => {
    setEnv("SSH_AUTH_SOCK", "/tmp/stale.sock");
    agentSpawns({ stdout: AGENT_OUT });

    const r = await ensureAgent();
    expect(r.started).toBe(true);
    expect(r.socket).toBe(SOCK);
    expect(calls.map((c) => c.cmd)).toEqual(["ssh-add", "ssh-agent"]);
  });

  it("loadKey reaches the agent it just spawned through the exported SSH_AUTH_SOCK", async () => {
    // The spawned channel carries no env, so ssh-add must inherit the SSH_AUTH_SOCK
    // startAgent wrote into process.env -- an env built any other way misses it.
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    const seen: (string | undefined)[] = [];
    execHandler = (cmd, args, env) => {
      if (cmd === "ssh-agent" && args[0] === "-s") return { stdout: AGENT_OUT };
      const sock = env ? env.SSH_AUTH_SOCK : process.env.SSH_AUTH_SOCK;
      seen.push(sock);
      return cmd === "ssh-add" && sock === SOCK
        ? { stdout: "Identity added" }
        : { fail: true, stderr: "Could not open a connection to your authentication agent." };
    };

    const r = await loadKey("~/.ssh/id_ed25519");

    expect(r).toEqual({ status: "ok", message: `Key loaded: ${join(homedir(), ".ssh", "id_ed25519")}` });
    expect(calls.map((c) => c.cmd)).toEqual(["ssh-agent", "ssh-add"]);
    // The child env is runArgs' copy of process.env at call time (loadKey always adds
    // SSH_ASKPASS_REQUIRE), so it carries the SSH_AUTH_SOCK startAgent exported, and no
    // override of its own.
    expect(calls[1].env?.SSH_AUTH_SOCK).toBe(SOCK);
    expect(calls[1].env?.SSH_ASKPASS_REQUIRE).toBe("never");
    expect(seen).toEqual([SOCK]);
  });

  it("kills exactly the pid it recorded, once", async () => {
    agentSpawns({ stdout: AGENT_OUT });
    await ensureAgent();

    killStartedAgent();
    expect(killed).toEqual([4242]);

    // index.ts calls this from both the signal handler and the exit handler, so the
    // second call must be a no-op rather than a second kill (or a kill of a pid the
    // OS has since recycled).
    killStartedAgent();
    expect(killed).toEqual([4242]);
  });

  it("swallows a kill against an already-dead pid and still clears it", async () => {
    agentSpawns({ stdout: AGENT_OUT });
    await ensureAgent();
    killError = Object.assign(new Error("kill ESRCH"), { code: "ESRCH" });

    expect(() => killStartedAgent()).not.toThrow();
    expect(killed).toEqual([4242]);

    // The pid is cleared even though the kill threw, so shutdown does not retry it.
    killError = null;
    killStartedAgent();
    expect(killed).toEqual([4242]);
  });

  it("kills nothing when no agent was ever spawned", () => {
    killStartedAgent();
    expect(killed).toEqual([]);
  });

  it("records NO pid when ssh-agent printed a socket but no SSH_AGENT_PID", async () => {
    agentSpawns({ stdout: `SSH_AUTH_SOCK=${SOCK}; export SSH_AUTH_SOCK;` });

    const r = await ensureAgent();
    expect(r.started).toBe(true);
    expect(r.env).toEqual({ SSH_AUTH_SOCK: SOCK, SSH_AGENT_PID: undefined });
    expect(process.env.SSH_AGENT_PID).toBeUndefined();

    killStartedAgent();
    expect(killed).toEqual([]);
  });

  it("reports the manual remedy when ssh-agent -s fails, and records no pid", async () => {
    agentSpawns({ fail: true, stderr: "ssh-agent: command not found" });

    const r = await ensureAgent();
    expect(r.running).toBe(false);
    expect(r.reachable).toBe(false);
    expect(r.started).toBe(false);
    expect(r.message).toBe('Could not start ssh-agent. Run manually: eval "$(ssh-agent -s)"');

    killStartedAgent();
    expect(killed).toEqual([]);
  });

  it("treats a zero-exit ssh-agent that printed no socket as a failure, and captures no pid", async () => {
    // The pid capture is nested INSIDE the socket branch: no socket means no
    // startedAgentPid, even though SSH_AGENT_PID is right there in the output.
    agentSpawns({ stdout: "SSH_AGENT_PID=4242; export SSH_AGENT_PID;" });

    const r = await ensureAgent();
    expect(r.started).toBe(false);
    expect(r.message).toBe('Could not start ssh-agent. Run manually: eval "$(ssh-agent -s)"');
    expect(process.env.SSH_AGENT_PID).toBeUndefined();

    killStartedAgent();
    expect(killed).toEqual([]);
  });
});

// ===========================================================================
// GAP -- checkSshAgent's two platform-exclusive branches.
//
// The Windows named-pipe branch and the non-win32 "SSH_AUTH_SOCK is not set"
// error can never both run on one machine, so exactly one of them is dead code
// on whatever box runs this suite. process.platform is controlled explicitly so
// BOTH execute here.
// ===========================================================================

describe("checkSshAgent -- both platform branches", () => {
  describe("win32 with no SSH_AUTH_SOCK (the named-pipe branch)", () => {
    beforeEach(() => {
      setPlatform("win32");
      setEnv("SSH_AUTH_SOCK", undefined);
    });

    it("reports the agent's key list on a successful ssh-add", async () => {
      execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });
      const r = await checkSshAgent();
      expect(r.status).toBe("ok");
      expect(r.message).toBe("Windows OpenSSH agent running with keys:\n256 SHA256:AAA jeff@box (ED25519)");
    });

    it("warns (not errors) when the agent answers 'The agent has no identities' on a NON-zero exit", async () => {
      execHandler = () => ({ fail: true, stderr: "The agent has no identities." });
      const r = await checkSshAgent();
      expect(r.status).toBe("warning");
      expect(r.message).toBe("Windows OpenSSH agent is running but has no keys loaded. Run: ssh-add <key-path>");
    });

    it("also accepts the short 'no identities' spelling", async () => {
      execHandler = () => ({ fail: true, stderr: "no identities" });
      expect((await checkSshAgent()).status).toBe("warning");
    });

    it("errors with the Windows service remedy when ssh-add cannot reach any agent", async () => {
      execHandler = () => ({ fail: true, stderr: "Error connecting to agent: No such file or directory" });
      const r = await checkSshAgent();
      expect(r.status).toBe("error");
      expect(r.message).toBe(
        "Windows OpenSSH Authentication Agent is not running. Start it: Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent",
      );
    });

    it("calls a ZERO-exit 'no identities' a warning, the same as the SSH_AUTH_SOCK branch", async () => {
      // This branch used to test the exit code first and report the empty-agent
      // notice as the key list of a healthy agent.
      execHandler = () => ({ stdout: "The agent has no identities." });
      const r = await checkSshAgent();
      expect(r.status).toBe("warning");
      expect(r.message).toBe("Windows OpenSSH agent is running but has no keys loaded. Run: ssh-add <key-path>");
    });

    it("probes the pipe with SSH_AUTH_SOCK deleted from the child env", async () => {
      execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });
      await checkSshAgent();
      expect(calls).toHaveLength(1);
      expect(Object.hasOwn(childEnv(0), "SSH_AUTH_SOCK")).toBe(false);
    });
  });

  describe("win32 with a set-but-STALE SSH_AUTH_SOCK", () => {
    const STALE = "/tmp/from-git-bash.sock";

    beforeEach(() => {
      setPlatform("win32");
      setEnv("SSH_AUTH_SOCK", STALE);
    });

    /** The stale socket answers nothing; the named pipe answers `pipe`. */
    function pipeAnswers(pipe: FakeRun): void {
      execHandler = (_cmd, _args, env) =>
        env && !Object.hasOwn(env, "SSH_AUTH_SOCK")
          ? pipe
          : { fail: true, stderr: "Error connecting to agent: No such file or directory" };
    }

    it("falls through to the named pipe, as ensureAgent does, instead of blaming a working agent", async () => {
      pipeAnswers({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });
      const r = await checkSshAgent();
      // A warning, not an error: the agent is up, but connections honour the stale
      // SSH_AUTH_SOCK first, so the variable is the thing to fix.
      expect(r.status).toBe("warning");
      expect(r.message).toContain("Windows OpenSSH agent is running");
      expect(r.message).toContain(`SSH_AUTH_SOCK is set to "${STALE}"`);
      expect(r.message).toContain("Unset SSH_AUTH_SOCK");
      expect(r.message).not.toContain("eval");
      expect((await ensureAgent()).reachable).toBe(true); // the two now agree the agent is there
    });

    it("errors with the Windows remedy, naming the stale socket, when the pipe is dead too", async () => {
      pipeAnswers({ fail: true, stderr: "Error connecting to agent: No such file or directory" });
      const r = await checkSshAgent();
      expect(r.status).toBe("error");
      expect(r.message).toContain(`SSH_AUTH_SOCK is set to "${STALE}"`);
      expect(r.message).toContain("Start-Service ssh-agent");
      expect(r.message).not.toContain("eval");
    });

    it("does not consult the pipe when the SSH_AUTH_SOCK agent answers", async () => {
      execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });
      expect((await checkSshAgent()).status).toBe("ok");
      expect(calls).toHaveLength(1);
    });
  });

  describe("non-win32 with no SSH_AUTH_SOCK", () => {
    beforeEach(() => {
      setPlatform("linux");
      setEnv("SSH_AUTH_SOCK", undefined);
    });

    it("errors without spawning anything at all", async () => {
      execHandler = () => ({ stdout: "should never run" });
      const r = await checkSshAgent();
      expect(r.status).toBe("error");
      expect(r.message).toBe("SSH_AUTH_SOCK is not set. ssh-agent is not running or not exported to this shell.");
      expect(calls).toHaveLength(0);
    });

    it("calls a zero-exit 'no identities' a WARNING here -- the mirror of the win32 wart above", async () => {
      setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");
      execHandler = () => ({ stdout: "The agent has no identities." });
      const r = await checkSshAgent();
      expect(r.status).toBe("warning");
      expect(r.message).toBe("ssh-agent is running but has no keys loaded. Run: ssh-add <key-path>");
    });
  });
});

// ===========================================================================
// GAP -- probeSshConnection's argv.
//
// A dropped `-p` makes ssh_test probe port 22 while reporting success for
// :2222 -- a false green on the exact check an operator runs BEFORE trusting a
// non-standard-port host.
// ===========================================================================

describe("probeSshConnection builds the ssh argv it claims to", () => {
  // `-F <temp file>` carries the same options to ProxyJump hops (probe-proxyjump.test.ts);
  // its path is random, so only its shape is pinned here.
  const expectedArgs = (host: string, port: string, globalKnownHosts = "/dev/null") => [
    "-o",
    "ConnectTimeout=5",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    "UserKnownHostsFile=/dev/null ~/.ssh/known_hosts ~/.ssh/known_hosts2",
    "-o",
    `GlobalKnownHostsFile=${globalKnownHosts}`,
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ControlPersist=no",
    "-o",
    "VerifyHostKeyDNS=no",
    "-F",
    expect.stringMatching(/ssh-mcp-probe-[^/]+\/ssh_config$/),
    "-p",
    port,
    "--",
    host,
    "echo",
    "SSH_OK",
  ];

  it("cannot write known_hosts: new keys go to the null device, changed keys are refused", async () => {
    // ssh_diagnose is annotated read-only and this server never pins a key as a
    // side effect of connecting. StrictHostKeyChecking=no with the default files
    // "Permanently added" an unknown host's key to ~/.ssh/known_hosts.
    execHandler = () => ({ stdout: "SSH_OK" });
    await probeSshConnection("box.example.test", 22);
    const opts = calls[0].args.filter((_, i, a) => a[i - 1] === "-o");
    expect(opts).not.toContain("StrictHostKeyChecking=no");
    expect(opts).toContain("StrictHostKeyChecking=accept-new");
    // ssh writes an accepted key to the FIRST file of the list only.
    const userFiles = opts.find((o) => o.startsWith("UserKnownHostsFile="))?.slice("UserKnownHostsFile=".length);
    expect(userFiles?.split(" ")[0]).toBe("/dev/null");
    // ...and still READS the operator's pins, so a changed key is detectable.
    expect(userFiles?.split(" ")).toContain("~/.ssh/known_hosts");
    expect(opts).toContain("GlobalKnownHostsFile=/dev/null");
    expect(opts).toContain("UpdateHostKeys=no");
    // `NUL` is a plain relative file name to Git for Windows' MSYS ssh.
    expect(calls[0].args.join(" ")).not.toMatch(/\bNUL\b/);
  });

  it("reports a changed host key as host-key-mismatch, not Permission denied", async () => {
    // What a tolerated mismatch prints: the banner, then a failed pubkey auth.
    execHandler = () => ({
      fail: true,
      stderr:
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
        "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
        "Password authentication is disabled to avoid man-in-the-middle attacks.\n" +
        "git@box.example.test: Permission denied (publickey).",
    });
    expect((await probeSshConnection("box.example.test", 22)).outcome).toBe("host-key-mismatch");
    expect((await testConnection("box.example.test")).message).toMatch(/^Host key mismatch for box\.example\.test\./);
  });

  it("reports accept-new's refusal of a changed key as host-key-mismatch", async () => {
    execHandler = () => ({
      fail: true,
      stderr:
        "Host key for box.example.test has changed and you have requested strict checking.\nHost key verification failed.",
    });
    expect((await probeSshConnection("box.example.test", 22)).outcome).toBe("host-key-mismatch");
  });

  it("uses StrictHostKeyChecking=yes under SSH_MCP_STRICT_HOSTKEYS, so ssh_test refuses what ssh_exec refuses", async () => {
    vi.stubEnv("SSH_MCP_STRICT_HOSTKEYS", "1");
    try {
      execHandler = () => ({ stdout: "SSH_OK" });
      await probeSshConnection("box.example.test", 22);
      const opts = calls[0].args.filter((_, i, a) => a[i - 1] === "-o");
      expect(opts).toContain("StrictHostKeyChecking=yes");
      expect(opts).not.toContain("StrictHostKeyChecking=accept-new");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("reports strict mode's refusal of an unpinned host as host-key-unknown, not a changed key", async () => {
    execHandler = () => ({
      fail: true,
      stderr:
        "No ED25519 host key is known for box.example.test and you have requested strict checking.\nHost key verification failed.",
    });
    expect((await probeSshConnection("box.example.test", 22)).outcome).toBe("host-key-unknown");
    expect((await testConnection("box.example.test")).message).toMatch(
      /is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on/,
    );
    expect((await checkConnectivity("box.example.test")).message).toMatch(
      /is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on/,
    );
  });

  describe("strict refusal on a non-22 port of a host pinned only by its bare entry", () => {
    const REFUSAL =
      "No ED25519 host key is known for [box.example.test]:2222 and you have requested strict checking.\nHost key verification failed.";

    it("says it is pinned only for port 22 -- in both checkConnectivity and testConnection", async () => {
      execHandler = (cmd, args) => {
        if (cmd === "ssh") return { fail: true, stderr: REFUSAL };
        if (cmd === "ssh-keygen" && args[0] === "-F" && args[1] === "box.example.test") {
          return { stdout: "# Host box.example.test found: line 1" };
        }
        return { stdout: "" };
      };

      for (const message of [
        (await checkConnectivity("box.example.test", 2222)).message,
        (await testConnection("box.example.test", 2222)).message,
      ]) {
        expect(message).toContain("pinned in known_hosts only for port 22");
        expect(message).toContain("OpenSSH's strict checking");
        expect(message).toContain("ssh_exec accepts it only if the key matches the port-22 entry");
        expect(message).toContain(keyscanCommand("box.example.test", 2222));
        expect(message).not.toContain("is not in known_hosts");
      }
      expect(calls.filter((c) => c.cmd === "ssh-keygen").map((c) => c.args)).toEqual([
        ["-F", "box.example.test"],
        ["-F", "box.example.test"],
      ]);
    });

    it("keeps the 'not in known_hosts' wording when the bare entry is absent too", async () => {
      execHandler = (cmd) => (cmd === "ssh" ? { fail: true, stderr: REFUSAL } : { stdout: "" });

      expect((await checkConnectivity("box.example.test", 2222)).message).toMatch(
        /is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on/,
      );
      expect((await testConnection("box.example.test", 2222)).message).toMatch(
        /is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on/,
      );
    });

    it("does not look up the bare entry on port 22, where it IS the port's own entry", async () => {
      // On port 22 OpenSSH names the host bare, not as [host]:port.
      const PORT22_REFUSAL = REFUSAL.replace("[box.example.test]:2222", "box.example.test");
      execHandler = (cmd) => (cmd === "ssh" ? { fail: true, stderr: PORT22_REFUSAL } : { stdout: "# found" });

      expect((await testConnection("box.example.test", 22)).message).toMatch(/is not in known_hosts/);
      expect(calls.some((c) => c.cmd === "ssh-keygen")).toBe(false);
    });
  });

  describe("strict refusal of an alias whose key is pinned under the alias only", () => {
    // `web` -> HostName 10.0.0.5. known_hosts holds `web` (what ssh_known_hosts_fix wrote
    // before it resolved aliases) but not 10.0.0.5. ssh_exec's verifier checks the union,
    // so it accepts; OpenSSH's strict check looks up the HostName and refuses. Saying
    // "not in known_hosts" contradicts ssh_known_hosts / ssh_exec.
    const REFUSAL =
      "No ED25519 host key is known for 10.0.0.5 and you have requested strict checking.\nHost key verification failed.";
    const aliasPinned = (cmd: string, args: string[]): FakeRun => {
      if (cmd === "ssh" && args[0] === "-G") return { stdout: "hostname 10.0.0.5\nport 22\n" };
      if (cmd === "ssh") return { fail: true, stderr: REFUSAL };
      if (cmd === "ssh-keygen" && args[0] === "-F" && args[1] === "web") return { stdout: "# Host web found: line 1" };
      return { stdout: "" };
    };

    it("says so in both checkConnectivity and testConnection", async () => {
      execHandler = aliasPinned;
      for (const message of [
        (await checkConnectivity("web", undefined, { host: "10.0.0.5", port: 22, fromConfig: true })).message,
        (await testConnection("web")).message,
      ]) {
        expect(message).toContain("pinned under the alias only; OpenSSH looks up the HostName");
        expect(message).toContain('"10.0.0.5"');
        expect(message).toContain(keyscanCommand("10.0.0.5"));
        expect(message).not.toContain("is not in known_hosts");
      }
    });

    it("keeps the 'not in known_hosts' wording when the alias is not pinned either", async () => {
      execHandler = (cmd, args) => (cmd === "ssh-keygen" ? { stdout: "" } : aliasPinned(cmd, args));
      expect((await testConnection("web")).message).toMatch(/is not in known_hosts and SSH_MCP_STRICT_HOSTKEYS is on/);
    });

    it("makes no alias-only claim when the HostName is pinned too", async () => {
      // Both names pinned, yet strict mode refused: the refusal cannot be about the
      // HostName, so "pinned under the alias only" and its keyscan advice would be false.
      execHandler = (cmd, args) =>
        cmd === "ssh-keygen" && args[0] === "-F" && args[1] === "10.0.0.5"
          ? { stdout: "# Host 10.0.0.5 found: line 2" }
          : aliasPinned(cmd, args);
      for (const message of [
        (await checkConnectivity("web", undefined, { host: "10.0.0.5", port: 22, fromConfig: true })).message,
        (await testConnection("web")).message,
      ]) {
        expect(message).not.toContain("pinned under the alias only");
      }
    });

    it("blames the unpinned ProxyJump hop the refusal names, not the alias or its HostName", async () => {
      // The reviewer's repro: web -> 10.0.0.5 via bastion, both web and 10.0.0.5
      // pinned, strict mode refuses bastion (the -F file makes hops strict too).
      const HOP_REFUSAL =
        "No ED25519 host key is known for bastion and you have requested strict checking.\nHost key verification failed.";
      execHandler = (cmd, args) => {
        if (cmd === "ssh" && args[0] === "-G") return { stdout: "hostname 10.0.0.5\nport 22\nproxyjump bastion\n" };
        if (cmd === "ssh") return { fail: true, stderr: HOP_REFUSAL };
        if (cmd === "ssh-keygen" && args[0] === "-F" && (args[1] === "web" || args[1] === "10.0.0.5")) {
          return { stdout: `# Host ${args[1]} found: line 1` };
        }
        return { stdout: "" };
      };
      for (const message of [
        (await checkConnectivity("web", undefined, { host: "10.0.0.5", port: 22, fromConfig: true })).message,
        (await testConnection("web")).message,
      ]) {
        expect(message).not.toContain("pinned under the alias only");
        expect(message).not.toContain('ssh-keyscan -H "10.0.0.5"');
        expect(message).toContain('"bastion"');
      }
    });

    it("makes no alias-only claim when the refusal names a HostKeyAlias rather than the HostName", async () => {
      // HostKeyAlias=webkey: OpenSSH looks up "webkey", so keyscan advice for the
      // HostName would not clear the refusal.
      const HKA_REFUSAL =
        "No ED25519 host key is known for webkey and you have requested strict checking.\nHost key verification failed.";
      execHandler = (cmd, args) =>
        cmd === "ssh" && args[0] !== "-G" ? { fail: true, stderr: HKA_REFUSAL } : aliasPinned(cmd, args);
      const message = (await testConnection("web")).message;
      expect(message).not.toContain("pinned under the alias only");
      expect(message).toContain('"webkey"');
    });

    it("looks nothing up under the alias when ssh_config does not rename the host", async () => {
      const ownRefusal = REFUSAL.replace("10.0.0.5", "box.example.test");
      execHandler = (cmd, args) => {
        if (cmd === "ssh" && args[0] === "-G") return { stdout: "hostname box.example.test\n" };
        if (cmd === "ssh") return { fail: true, stderr: ownRefusal };
        return aliasPinned(cmd, args);
      };
      expect((await testConnection("box.example.test")).message).toMatch(/is not in known_hosts/);
      expect(calls.some((c) => c.cmd === "ssh-keygen")).toBe(false);
    });
  });

  it("classifies runArgs' own kill-on-timeout as timed-out, not unknown", async () => {
    // execFileSync's timeout throws code ETIMEDOUT with empty streams and the
    // message "spawnSync ssh ETIMEDOUT", which contains no "timed out".
    execHandler = () => {
      throw Object.assign(new Error("spawnSync ssh ETIMEDOUT"), { code: "ETIMEDOUT", signal: "SIGTERM" });
    };
    const r = await probeSshConnection("box.example.test", 22);
    expect(r.outcome).toBe("timed-out");
    expect(r.output).toBe("ssh timed out after 10s and was killed");
    expect((await checkConnectivity("box.example.test")).message).toMatch(
      /^Connection timed out to box\.example\.test:22/,
    );
  });

  it("passes the requested port through as `-p <port>`", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    const r = await probeSshConnection("box.example.test", 2222);
    expect(r.outcome).toBe("ok");
    expect(calls).toHaveLength(1);
    expect(calls[0].cmd).toBe("ssh");
    expect(calls[0].args).toEqual(expectedArgs("box.example.test", "2222"));
  });

  it("spells the default port explicitly rather than omitting -p", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    await probeSshConnection("box.example.test", 22);
    expect(calls[0].args).toEqual(expectedArgs("box.example.test", "22"));
  });

  it("puts `--` immediately before the host so nothing after it is read as a flag", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    await probeSshConnection("box.example.test", 22);
    const args = calls[0].args;
    expect(args[args.indexOf("--") + 1]).toBe("box.example.test");
  });

  it("reports elapsed wall time for the invocation", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    const r = await probeSshConnection("box.example.test", 22);
    expect(typeof r.elapsedMs).toBe("number");
    expect(r.elapsedMs).toBeGreaterThanOrEqual(0);
  });

  it("does NOT report ok on a zero exit that never echoed SSH_OK", async () => {
    execHandler = () => ({ stdout: "Welcome to Ubuntu" });
    const r = await probeSshConnection("box.example.test", 22);
    expect(r.outcome).toBe("unknown");
    expect(r.output).toBe("Welcome to Ubuntu");
  });

  it("carries the port into ssh_test's probe, not just into its message", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    const r = await testConnection("box.example.test", 2222);
    expect(r.status).toBe("ok");
    expect(r.message).toContain("box.example.test:2222");
    // calls[0] is the `ssh -G` that resolves the known_hosts target, run before the probe
    // so the probe verifies against the files it names. This stub's `ssh -G` names none,
    // so they are OpenSSH's defaults: ~/.ssh/known_hosts{,2} after the null device, and
    // the default GlobalKnownHostsFile pair READ in place of the null device. Reading a
    // global file cannot pin anything: OpenSSH writes new and updated keys only to the
    // first UserKnownHostsFile (here /dev/null), never to a GlobalKnownHostsFile.
    expect(calls[0].args[0]).toBe("-G");
    const global = probeKnownHostsFiles(defaultKnownHostsFiles())?.global.join(" ");
    expect(global).not.toContain("/dev/null");
    expect(calls.find((c) => c.args[0] !== "-G")?.args).toEqual(expectedArgs("box.example.test", "2222", global));
  });

  it("carries the port into the diagnose() connectivity check too", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    const r = await checkConnectivity("box.example.test", 2222);
    expect(r.status).toBe("ok");
    expect(calls[0].args).toEqual(expectedArgs("box.example.test", "2222"));
  });

  it("passes no -p when the diagnose() check is called without one, so ssh_config's Port applies", async () => {
    execHandler = () => ({ stdout: "SSH_OK" });
    await checkConnectivity("box.example.test");
    expect(calls[0].args).toEqual(expectedArgs("box.example.test", "22").filter((a) => a !== "-p" && a !== "22"));
  });
});

// ===========================================================================
// GAP -- checkSshKeys on a fresh machine, and how it differs from the
// listSshKeys scan of the same directory.
// ===========================================================================

describe("checkSshKeys on a fresh machine", () => {
  const NO_KEYS = 'No SSH private keys found in ~/.ssh/. Generate one: ssh-keygen -t ed25519 -C "your@email.com"';

  it("tells the operator to create ~/.ssh when the directory does not exist", () => {
    sshDir = { kind: "missing" };
    const r = checkSshKeys();
    expect(r.status).toBe("error");
    expect(r.message).toBe("~/.ssh directory does not exist. Run: mkdir -p ~/.ssh && chmod 700 ~/.ssh");
  });

  it("tells the operator to generate a key when the directory exists but is empty", () => {
    sshDir = { kind: "files", files: {} };
    const r = checkSshKeys();
    expect(r.status).toBe("error");
    expect(r.message).toBe(NO_KEYS);
  });

  it("still reports 'no keys' when the directory holds only non-key files", () => {
    sshDir = {
      kind: "files",
      files: { known_hosts: "host ssh-ed25519 AAA", config: "Host *\n  User jeff", environment: "FOO=bar" },
    };
    expect(checkSshKeys().message).toBe(NO_KEYS);
  });

  it("still reports 'no keys' when the directory holds only a PUBLIC key", () => {
    sshDir = { kind: "files", files: { "id_ed25519.pub": "ssh-ed25519 AAAAC3 jeff@box" } };
    expect(checkSshKeys().message).toBe(NO_KEYS);
  });

  it("does NOT count a default-named file by existence alone: a zero-byte id_ed25519 is no key", () => {
    // checkSshKeys and listSshKeys share one scan now; it used to count default names
    // on existsSync alone and report "Found" for an empty file listSshKeys skipped.
    sshDir = { kind: "files", files: { id_ed25519: "" } };
    expect(checkSshKeys().message).toBe(NO_KEYS);
  });

  it("finds a default-named key whose content is a private key", () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV } };
    const r = checkSshKeys();
    expect(r.status).toBe("ok");
    expect(r.message).toBe("Found SSH keys: id_ed25519");
  });

  it("skips a non-regular entry and closes every descriptor it opened", () => {
    sshDir = { kind: "files", files: { id_ed25519: OPENSSH_PRIV, fifo_key: OPENSSH_PRIV } };
    fdState.notRegular.add("fifo_key");
    try {
      expect(checkSshKeys().message).toBe("Found SSH keys: id_ed25519");
      expect(fdState.open.size).toBe(0);
    } finally {
      fdState.notRegular.clear();
    }
  });

  it("finds a non-default key only when its CONTENT looks like a private key", () => {
    sshDir = { kind: "files", files: { work_key: OPENSSH_PRIV, notes_txt: "just a note" } };
    const r = checkSshKeys();
    expect(r.status).toBe("ok");
    expect(r.message).toBe("Found SSH keys: work_key");
  });

  it("lists the default keys first, then the content-detected ones", () => {
    sshDir = { kind: "files", files: { work_key: OPENSSH_PRIV, id_rsa: OPENSSH_PRIV, id_ed25519: OPENSSH_PRIV } };
    expect(checkSshKeys().message).toBe("Found SSH keys: id_ed25519, id_rsa, work_key");
  });

  it("falls back to opening the default names directly when readdir fails", () => {
    sshDir = {
      kind: "unreadable",
      error: new Error("EACCES: permission denied, scandir"),
      files: { id_ed25519: OPENSSH_PRIV, id_rsa: "" },
    };
    const r = checkSshKeys();
    expect(r.status).toBe("ok");
    expect(r.message).toBe("Found SSH keys: id_ed25519");
  });

  it("reports 'no keys' when readdir fails and no default-named key exists either", () => {
    sshDir = { kind: "unreadable", error: new Error("ENOTDIR: not a directory, scandir"), files: {} };
    expect(checkSshKeys().message).toBe(NO_KEYS);
  });

  it("skips a DOTFILE private key, exactly as listSshKeys does", async () => {
    // One shared scan, one dotfile rule: the two scanners used to disagree here.
    sshDir = { kind: "files", files: { ".hidden_key": OPENSSH_PRIV } };
    expect(checkSshKeys().message).toBe(NO_KEYS);

    scanWith({ agent: { stdout: "The agent has no identities." } });
    expect((await listSshKeysDetailed()).keys).toEqual([]);
  });
});

describe("listSshKeysDetailed distinguishes an empty ~/.ssh from an unusable one", () => {
  it("returns status 'no-dir' without probing the agent at all", async () => {
    sshDir = { kind: "missing" };
    execHandler = () => ({ stdout: "should never run" });
    const r = await listSshKeysDetailed();
    expect(r.status).toBe("no-dir");
    expect(r.dir).toBe(join(homedir(), ".ssh"));
    expect(r.keys).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it("returns status 'unreadable' with the errno reason when readdir throws", async () => {
    sshDir = {
      kind: "unreadable",
      error: new Error("EACCES: permission denied, scandir '/home/jeff/.ssh'"),
      files: {},
    };
    scanWith({ agent: { stdout: "The agent has no identities." } });
    const r = await listSshKeysDetailed();
    expect(r.status).toBe("unreadable");
    expect(r.keys).toEqual([]);
    expect(r.status === "unreadable" && r.reason).toContain("EACCES: permission denied");
  });

  it("returns status 'ok' with an empty list when the directory holds no keys", async () => {
    sshDir = { kind: "files", files: { known_hosts: "host ssh-ed25519 AAA" } };
    scanWith({ agent: { stdout: "The agent has no identities." } });
    const r = await listSshKeysDetailed();
    expect(r.status).toBe("ok");
    expect(r.keys).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Gaps closed one at a time from a coverage sweep. Each was verified against the
// existing suite before being written -- several near-misses turned out to be
// mock FIXTURES repeating a string rather than real coverage of the branch.
// ---------------------------------------------------------------------------

describe("G1 -- diagnose() assembles suggestions and the overall ladder", () => {
  /** Scripts every subprocess diagnose() makes, so the whole report is deterministic. */
  function scriptMachine(opts: { agent?: FakeRun; keys?: Record<string, string>; known?: FakeRun; conn?: FakeRun }) {
    sshDir = {
      kind: "files",
      files: opts.keys ?? {
        id_ed25519: "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
      },
    };
    execHandler = (cmd, args) => {
      if (cmd === "ssh-add") return opts.agent ?? { stdout: "256 SHA256:abc user@host (ED25519)" };
      if (cmd === "ssh-keygen" && args[0] === "-F") return opts.known ?? { stdout: "" };
      if (cmd === "ssh-keygen") return { stdout: "256 SHA256:abc user@host (ED25519)" };
      if (cmd === "ssh") return opts.conn ?? { stdout: "SSH_OK" };
      return { fail: true, stderr: "unscripted" };
    };
  }

  it("emits the agent, key and known_hosts suggestions keyed off each check's status", async () => {
    scriptMachine({
      agent: { fail: true, stderr: "Could not open a connection to your authentication agent." },
      keys: {},
      known: { fail: true, stderr: "" },
      conn: { fail: true, stderr: "Permission denied (publickey)." },
    });
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test");

    expect(report.suggestions).toContain('Start ssh-agent: eval "$(ssh-agent -s)"');
    expect(report.suggestions).toContain('Generate a key: ssh-keygen -t ed25519 -C "your@email.com"');
    expect(report.suggestions).toContain(`Add host key: ${keyscanCommand("web1.test")}`);
  });

  it("suggests the Windows service, not `eval $(ssh-agent -s)`, for a dead agent on win32", async () => {
    scriptMachine({ agent: { fail: true, stderr: "Error connecting to agent: No such file or directory" } });
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", undefined);

    const report = await diagnose("web1.test");

    expect(report.suggestions.join("\n")).not.toContain("eval");
    expect(report.suggestions).toContain(
      "Start the Windows OpenSSH agent: Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent",
    );
  });

  it("suggests loading a key when the agent answers with no identities", async () => {
    scriptMachine({ agent: { fail: true, stderr: "The agent has no identities." } });
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test");

    expect(report.checks.find((c) => c.name === "SSH Agent")).toMatchObject({ status: "warning" });
    expect(report.suggestions).toContain("Load your key: ssh-add ~/.ssh/id_ed25519");
    expect(report.suggestions.join("\n")).not.toContain("Start ssh-agent");
  });

  it("does NOT suggest loading a key for a stale SSH_AUTH_SOCK beside a live Windows agent", async () => {
    scriptMachine({});
    setPlatform("win32");
    setEnv("SSH_AUTH_SOCK", "/tmp/stale.sock");
    const machine = execHandler;
    // ssh-add fails while the child sees the stale socket, and lists a key through
    // the named pipe (SSH_AUTH_SOCK removed from the child env).
    execHandler = (cmd, args, env) => {
      if (cmd === "ssh-add") {
        const sock = env ? env.SSH_AUTH_SOCK : process.env.SSH_AUTH_SOCK;
        return sock
          ? { fail: true, stderr: "Error connecting to agent: No such file or directory" }
          : { stdout: "256 SHA256:abc user@host (ED25519)" };
      }
      return machine ? machine(cmd, args, env) : { fail: true, stderr: "unscripted" };
    };

    const report = await diagnose("web1.test");

    const agentCheck = report.checks.find((c) => c.name === "SSH Agent");
    expect(agentCheck?.status).toBe("warning");
    expect(agentCheck?.message).toContain("Unset SSH_AUTH_SOCK");
    expect(report.suggestions.join("\n")).not.toContain("Load your key");
    expect(report.suggestions.join("\n")).not.toContain("Start the Windows OpenSSH agent");
  });

  it("builds port-aware known_hosts suggestions on a non-default port", async () => {
    // POSIX pinned: the win32 changed-key remedy is a single "Replace" line (below).
    setPlatform("linux");
    scriptMachine({ known: { fail: true, stderr: "" }, conn: { fail: true, stderr: "Host key verification failed." } });
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test", 2222);

    // Scanning port 22 (or removing the bare entry) for a :2222 host fixes nothing.
    expect(report.suggestions).toContain(`Add host key: ${keyscanCommand("web1.test", 2222)}`);
    expect(report.suggestions).toContain('Remove stale host key: ssh-keygen -R "[web1.test]:2222"');
  });

  it("states the hostname rule isValidHostname actually applies", async () => {
    const report = await diagnose("host:2222");
    expect(report.suggestions).toEqual([
      "Provide a valid hostname: letters, digits, dots, underscores and hyphens (not leading), or a bracketed IPv6 literal like [::1]. Pass the port separately, not as host:port.",
    ]);
    expect(report.suggestions[0]).not.toContain("colons");
  });

  it("adds the Permission-denied pair by STRING-MATCHING checkConnectivity's own prose", async () => {
    // Fragile by construction: diagnose() keys off `conn.message.includes(...)`, so
    // rewording checkConnectivity's message silently drops these two suggestions.
    // Pinned so that coupling is visible rather than accidental.
    scriptMachine({ conn: { fail: true, stderr: "Permission denied (publickey)." } });
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test");

    expect(report.suggestions).toContain("Check loaded keys: ssh-add -l");
    expect(report.suggestions).toContain("Verify correct username for this host");
  });

  it("adds the host-key-verification pair from the same prose coupling", async () => {
    setPlatform("linux");
    scriptMachine({ conn: { fail: true, stderr: "Host key verification failed." } });
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test");

    expect(report.suggestions).toContain('Remove stale host key: ssh-keygen -R "web1.test"');
    expect(report.suggestions).toContain(`Re-add host key: ${keyscanCommand("web1.test")}`);
  });

  it("on win32 the changed-key remedy is ONE line led by ssh_known_hosts_fix, not remove-then-fix", async () => {
    // ssh_known_hosts_fix already removes the stale key, so a separate
    // `ssh-keygen -R` suggestion ahead of it would be a redundant first step.
    setPlatform("win32");
    scriptMachine({ conn: { fail: true, stderr: "Host key verification failed." } });
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");

    const report = await diagnose("web1.test", 2222);

    expect(report.suggestions).toContain(
      `Replace stale host key: ${replaceHostKeyCommand("web1.test", 2222, "win32")}`,
    );
    expect(report.suggestions.join("\n")).not.toContain("Remove stale host key");
    expect(report.suggestions.join("\n")).not.toContain("Re-add host key");
  });

  it("resolves `overall` as error > warning > ok, not by counting", async () => {
    scriptMachine({ conn: { fail: true, stderr: "Connection refused" } });
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/agent.sock");
    expect((await diagnose("web1.test")).overall).toBe("error");

    // No error, one warning (host absent from known_hosts) -> warning, not ok.
    scriptMachine({ known: { fail: true, stderr: "" }, conn: { stdout: "SSH_OK" } });
    expect((await diagnose("web2.test")).overall).toBe("warning");

    // known_hosts must EXIST on disk for checkKnownHosts to reach its ok branch --
    // without the file it warns before ever running `ssh-keygen -F`.
    scriptMachine({
      keys: {
        id_ed25519: "-----BEGIN OPENSSH PRIVATE KEY-----body-----END OPENSSH PRIVATE KEY-----",
        known_hosts: "web3.test ssh-ed25519 AAAA",
      },
      known: { stdout: "# Host web3.test found: line 1\nweb3.test ssh-ed25519 AAAA" },
      conn: { stdout: "SSH_OK" },
    });
    expect((await diagnose("web3.test")).overall).toBe("ok");
  });

  it("rejects an invalid hostname before running any check at all", async () => {
    execHandler = () => ({ fail: true, stderr: "must not be reached" });

    const report = await diagnose("host$(whoami)");

    expect(report.overall).toBe("error");
    expect(report.checks).toHaveLength(1);
    expect(report.checks[0].name).toBe("Input Validation");
    expect(calls).toEqual([]); // nothing was spawned
  });
});

describe("G3 -- checkKnownHosts' three outcomes, with the subprocess faked", () => {
  it("passes the host to `ssh-keygen -F` and reports a hit", async () => {
    sshDir = { kind: "files", files: { known_hosts: "web1.test ssh-ed25519 AAAA" } };
    execHandler = () => ({ stdout: "# Host web1.test found: line 3\nweb1.test ssh-ed25519 AAAA" });

    const result = await checkKnownHosts("web1.test");

    expect(result.status).toBe("ok");
    expect(result.message).toBe('Host "web1.test" found in known_hosts');
    expect(calls[0]).toMatchObject({ cmd: "ssh-keygen", args: ["-F", "web1.test"] });
  });

  it("warns when -F succeeds but returns nothing -- the host is simply absent", async () => {
    sshDir = { kind: "files", files: { known_hosts: "other.test ssh-ed25519 AAAA" } };
    execHandler = () => ({ stdout: "   \n  " });

    const result = await checkKnownHosts("web1.test");

    expect(result.status).toBe("warning");
    expect(result.message).toContain("not in known_hosts");
  });

  it("looks up `[host]:port` first on a non-default port, then the bare entry", async () => {
    sshDir = { kind: "files", files: { known_hosts: "x" } };
    execHandler = (_cmd, args) =>
      args[1] === "[web1.test]:2222" ? { stdout: "# Host [web1.test]:2222 found: line 1\n..." } : { stdout: "" };

    const result = await checkKnownHosts("web1.test", 2222);

    expect(result).toEqual({ status: "ok", message: 'Host "web1.test" (port 2222) found in known_hosts' });
    expect(calls.map((c) => c.args)).toEqual([["-F", "[web1.test]:2222"]]);
  });

  it("WARNS when only the bare (port-22) entry exists on a non-default port -- it cannot reject a key there", async () => {
    // buildHostVerifier (ssh.ts) uses a bare entry on a non-22 port only to ACCEPT a
    // matching key; a different key is still accepted unverified. A PASS here hid that.
    sshDir = { kind: "files", files: { known_hosts: "x" } };
    execHandler = (_cmd, args) =>
      args[1] === "web1.test" ? { stdout: "# Host web1.test found: line 1" } : { stdout: "" };

    const result = await checkKnownHosts("web1.test", 2222);

    expect(result.status).toBe("warning");
    expect(result.message).toContain("pinned in known_hosts only for port 22");
    expect(result.message).toContain("can accept but never reject a key on port 2222");
    // Strict mode DOES refuse a key the bare entry does not match (unknown-host-strict
    // in buildHostVerifier), so "accepted unverified" must carry that qualifier.
    expect(result.message).toContain("accepted unverified (or refused when SSH_MCP_STRICT_HOSTKEYS=1)");
    expect(result.message).toContain(keyscanCommand("web1.test", 2222));
    expect(calls.map((c) => c.args[1])).toEqual(["[web1.test]:2222", "web1.test"]);
  });

  it("diagnose() keeps the port-aware keyscan suggestion when the host is pinned only bare", async () => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", undefined);
    sshDir = { kind: "files", files: { known_hosts: "x" } };
    execHandler = (cmd, args) => {
      if (cmd === "ssh-keygen" && args[0] === "-F") {
        return args[1] === "web1.test" ? { stdout: "# Host web1.test found: line 1" } : { stdout: "" };
      }
      if (cmd === "ssh") return { stdout: "SSH_OK" };
      return { fail: true, stderr: "" };
    };

    const report = await diagnose("web1.test", 2222);

    expect(report.checks.find((c) => c.name === "Known Hosts")?.status).toBe("warning");
    expect(report.suggestions).toContain(`Add host key: ${keyscanCommand("web1.test", 2222)}`);
  });

  it("looks up an IPv6 host by its BARE address at the default port", async () => {
    // `ssh-keygen -F '[::1]'` misses a `::1` line; `-F '::1'` hits it.
    sshDir = { kind: "files", files: { known_hosts: "x" } };
    execHandler = (_cmd, args) => (args[1] === "::1" ? { stdout: "# Host ::1 found: line 1" } : { stdout: "" });

    expect((await checkKnownHosts("[::1]")).status).toBe("ok");
    expect(calls.map((c) => c.args)).toEqual([["-F", "::1"]]);
  });

  it("describes trust-always / strict mode and a port-aware keyscan, not a prompt", async () => {
    sshDir = { kind: "files", files: { known_hosts: "x" } };
    execHandler = () => ({ stdout: "" });

    const { message } = await checkKnownHosts("[::1]", 2222);

    expect(message).not.toContain("prompt");
    expect(message).toContain("SSH_MCP_STRICT_HOSTKEYS=1");
    expect(message).toContain(keyscanCommand("::1", 2222));
  });

  it("warns when known_hosts does not exist at all, without spawning anything", async () => {
    sshDir = { kind: "files", files: {} };
    execHandler = () => ({ fail: true, stderr: "must not be reached" });

    const result = await checkKnownHosts("web1.test");

    expect(result.status).toBe("warning");
    expect(result.message).toContain("does not exist");
    expect(calls).toEqual([]);
  });
});

describe("G5 -- checkSshConfig reports an absent config file", () => {
  it("says 'no config file' rather than 'no entry for this host'", () => {
    sshDir = { kind: "files", files: {} };

    const result = checkSshConfig("web1.test");

    expect(result.status).toBe("ok");
    expect(result.message).toBe("No ~/.ssh/config file (using defaults)");
  });
});

describe("runArgs hides the child's console window, with or without an env override", () => {
  // oam 0.19.1 stopped applying CREATE_NO_WINDOW to every child and Node never did,
  // so an ssh / ssh-add probe without windowsHide flashes a console on Windows.
  it("runArgs (diagnose.ts) passes windowsHide: true", () => {
    execHandler = () => ({ stdout: "OpenSSH_9.9" });
    runArgs("ssh", ["-V"]);
    expect(calls).toHaveLength(1);
    expect(calls[0].windowsHide).toBe(true);
  });

  it("runArgs with an env override (ensureAgent's probe) passes windowsHide: true", async () => {
    setPlatform("linux");
    setEnv("SSH_AUTH_SOCK", "/tmp/real-agent.sock");
    execHandler = () => ({ stdout: "256 SHA256:AAA jeff@box (ED25519)" });
    await ensureAgent();
    const probe = calls.find((c) => c.cmd === "ssh-add" && c.env !== undefined);
    expect(probe?.windowsHide).toBe(true);
  });
});

describe("G6 -- runArgs falls back to err.message when both streams are empty", () => {
  it("surfaces the thrown Error's message rather than an empty string", () => {
    // ENOENT (binary missing) throws with no stdout and no stderr, so the joined
    // output is "" and the message is all that is left. Every other fixture in this
    // file populates a stream, so this fallback is otherwise never executed.
    execHandler = () => {
      throw new Error("spawnSync ssh-keygen ENOENT");
    };

    const { stdout, ok } = runArgs("ssh-keygen", ["-l"]);

    expect(ok).toBe(false);
    expect(stdout).toBe("spawnSync ssh-keygen ENOENT");
  });
});

describe("G2/G4 -- fixKnownHosts' scan-and-append half", () => {
  const keygenHit = (t: string) => ({ stdout: `# Host ${t} found: line 1\n/home/u/.ssh/known_hosts updated.` });

  it("inserts `-p <port>` into the ssh-keyscan argv on a non-default port", async () => {
    execHandler = (cmd, args) => {
      if (cmd === "ssh-keygen" && args[0] === "-R") return keygenHit(args[1]);
      return { stdout: "[db.test]:2222 ssh-ed25519 AAAA" };
    };

    await fixKnownHosts("db.test", 2222);

    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "-p", "2222", "db.test"]);
  });

  it("omits -p on the default port", async () => {
    execHandler = (cmd, args) => {
      if (cmd === "ssh-keygen" && args[0] === "-R") return keygenHit(args[1]);
      return { stdout: "db.test ssh-ed25519 AAAA" };
    };

    await fixKnownHosts("db.test");

    expect(calls.find((c) => c.cmd === "ssh-keyscan")?.args).toEqual(["-H", "db.test"]);
  });

  it("wraps the scanned key in newlines so it cannot glue onto an unterminated last line", async () => {
    execHandler = (cmd, args) => {
      if (cmd === "ssh-keygen" && args[0] === "-R") return keygenHit(args[1]);
      return { stdout: "  db.test ssh-ed25519 AAAA  " };
    };

    await fixKnownHosts("db.test");

    expect(appends).toHaveLength(1);
    expect(appends[0].data).toBe("\ndb.test ssh-ed25519 AAAA\n");
    expect(appends[0].path).toContain("/.ssh/known_hosts");
  });

  it("reports a write failure but STILL lists the removals that already happened", async () => {
    // The scan succeeded and the stale key really was removed, so the operator needs
    // to see that even though the call failed overall.
    execHandler = (cmd, args) => {
      if (cmd === "ssh-keygen" && args[0] === "-R") return keygenHit(args[1]);
      return { stdout: "db.test ssh-ed25519 AAAA" };
    };
    appendError = new Error("EACCES: permission denied, open '/home/u/.ssh/known_hosts'");

    const result = await fixKnownHosts("db.test");

    expect(result.status).toBe("error");
    expect(result.message).toContain("Scanned key but failed to write known_hosts");
    expect(result.message).toContain("EACCES");
    expect(result.actions).toContain("Removed old host key for db.test");
  });
});

describe("G7 -- configLookup's error branch and field mapping", () => {
  it("returns the error string when `ssh -G` fails", async () => {
    execHandler = () => ({ fail: true, stderr: "ssh: Could not resolve hostname nope.test" });

    const result = await configLookup("nope.test");

    expect("error" in result).toBe(true);
    if ("error" in result) {
      expect(result.error).toContain("Failed to resolve SSH config for nope.test");
      expect(result.error).toContain("Could not resolve hostname");
    }
  });

  it("maps hostname/user/port/identityFile off `ssh -G` output -- the alias resolution", async () => {
    // Resolving an alias to its real host is the entire point of ssh_config_lookup.
    execHandler = () => ({
      stdout: [
        "host prod",
        "hostname 10.0.0.5",
        "user deploy",
        "port 2222",
        "identityfile ~/.ssh/prod_ed25519",
        "proxyjump bastion.test",
      ].join("\n"),
    });

    const result = await configLookup("prod");

    expect("error" in result).toBe(false);
    if (!("error" in result)) {
      expect(result.hostname).toBe("10.0.0.5");
      expect(result.user).toBe("deploy");
      expect(result.port).toBe("2222");
      expect(result.identityFile).toEqual(["~/.ssh/prod_ed25519"]);
      expect(result.proxyJump).toBe("bastion.test");
      expect(result.raw).toContain("hostname 10.0.0.5");
    }
  });

  it("exposes every value of a repeated keyword in `multi`, leaving `all` last-wins", async () => {
    // `ssh -G` prints one line per LocalForward / SendEnv / CertificateFile value
    // (ssh-config-multivalue.test.ts has the real captures); `all` alone kept only the last.
    execHandler = () => ({
      stdout: [
        "hostname 10.0.0.5",
        "localforward 8080 [localhost]:80",
        "localforward 8443 [localhost]:443",
        "identityfile ~/.ssh/id_a",
        "identityfile ~/.ssh/id_b",
        "sendenv LANG",
        "sendenv FOO",
      ].join("\r\n"),
    });

    const result = await configLookup("prod");

    expect("error" in result).toBe(false);
    if (!("error" in result)) {
      expect(result.multi.localforward).toEqual(["8080 [localhost]:80", "8443 [localhost]:443"]);
      expect(result.multi.sendenv).toEqual(["LANG", "FOO"]);
      expect(result.multi.identityfile).toEqual(["~/.ssh/id_a", "~/.ssh/id_b"]);
      expect(result.identityFile).toEqual(["~/.ssh/id_a", "~/.ssh/id_b"]);
      expect(result.all.localforward).toBe("8443 [localhost]:443");
      expect(result.all.identityfile).toBeUndefined();
    }
  });

  it("drops proxyjump/proxycommand when ssh -G reports the literal 'none'", async () => {
    execHandler = () => ({ stdout: ["hostname web1.test", "proxyjump none", "proxycommand none"].join("\n") });

    const result = await configLookup("web1.test");

    expect("error" in result).toBe(false);
    if (!("error" in result)) {
      expect(result.proxyJump).toBeUndefined();
      expect(result.proxyCommand).toBeUndefined();
    }
  });
});
