import { generateKeyPairSync } from "node:crypto";
import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { asyncVerifier } from "./helpers/exec-file-from-sync.js";

// ---------------------------------------------------------------------------
// What this suite pins
//
// Four ssh.ts behaviors that decide whether a normal day goes wrong quietly:
//
//   1. readFile's size guard -- the refusal AND the `finally { sftp.end() }` that
//      runs on that throw path. Pointing ssh_read_file at a production log is an
//      ordinary mistake; a regression buffers the whole file into a string and an
//      MCP frame, and leaks one SFTP session per attempt.
//   2. connectWithProxy's jump-client teardown on ALL FOUR exits -- forwardOut
//      failing, the target erroring, the target closing, and the target's connect()
//      throwing synchronously (an unparsable privateKey). A bastion with forwarding
//      restricted (PermitOpen) fails at forwardOut, and without endJump every
//      attempt leaves a live bastion connection behind. The close path is what
//      backs the documented "jump connections close with the target".
//   3. statFile turning ssh2's isFile/isDirectory/isSymbolicLink METHODS into plain
//      booleans, and masking mode to 4-digit octal. ssh2 reports mode with the
//      file-type bits SET (33188 for an 0644 file), so a bare toString(8) surfaces
//      "100644"; dropping the method-to-boolean step makes the whole ssh_stat
//      result serialize as `{}` over MCP.
//   4. The explicit-password short-circuit: password set => NEITHER agent nor
//      privateKey. On Windows `agentSock` defaults to the named pipe with no service
//      check, so a regression that lets the agent through changes which method is
//      negotiated -- and, because pool.ts fingerprints the resolved auth material,
//      changes the pooled connection's identity with it.
// ---------------------------------------------------------------------------

const stubs = vi.hoisted(() => ({
  /** Home directory ssh.ts sees. Pointed at a temp path with no ~/.ssh. */
  home: "",
  /** `ssh -G <host>` script. null => the probe fails, as if ssh were not installed. */
  sshConfigLines: null as string[] | null,
  /** With sshConfigLines null: what the failed `ssh -G` reports. Default: the no-ssh shape. */
  sshConfigFailure: null as { stdout: string; exitCode?: number } | null,
  // --- fake ssh2 Client (see the vi.mock below) ---
  /** Every FakeClient that has been dialed, in dial order. */
  clients: [] as any[],
  /** Non-null => forwardOut hands this error back instead of a stream. */
  forwardOutError: null as Error | null,
  /** How the TARGET dial (the one carrying `sock`) behaves once connected. */
  targetOutcome: { kind: "ready" } as
    | { kind: "ready" }
    | { kind: "error"; err: Error }
    | { kind: "throw"; err: Error }
    // Emits each error in turn, then (unless `thenClose` is false) close -- WITHOUT end().
    | { kind: "errors"; errs: Error[]; thenClose?: boolean },
  /** Every forwarded channel forwardOut handed back, each counting its own close() calls. */
  streams: [] as any[],
  /** When true, a SECOND end() on a client throws -- proving endJump's try/catch. */
  endThrowsOnSecondCall: false,
  /**
   * `ssh-keygen -F <target>` script, keyed by the exact target string. Anything not
   * listed is a miss. This is what lets a test have known_hosts answer for the
   * RESOLVED hostname while missing on the alias the caller actually typed.
   */
  knownHosts: {} as Record<string, string>,
  /** Every runArgs call, so a test can count subprocess spawns (the memo tests). */
  runArgsCalls: [] as { cmd: string; args: string[] }[],
  /**
   * Scripted results for the diagnostic CHECKS formatDiagnostics runs (G11). They live in
   * diagnose.ts and call its own runArgs, which the runArgs stub above cannot reach, so
   * they are replaced whole. null => the real check.
   */
  diag: null as null | Record<"agent" | "keys" | "config" | "knownHosts", { status: string; message: string }>,
  /** Every host the scripted known_hosts check was asked about. */
  knownHostsChecked: [] as string[],
}));

// A fake ssh2 Client. ssh2's runtime `Client` is imported by ssh.ts alone, so faking
// it here buys the REAL connectRaw / connectWithProxy path with no socket. Each
// instance counts its own end() calls, which is the whole point: every assertion
// below is about how many times the JUMP client got torn down.
vi.mock("ssh2", async () => {
  const { EventEmitter: EE } = await import("node:events");

  class FakeClient extends EE {
    /** "jump" until a dial arrives carrying `sock`, which only the target does. */
    role: "jump" | "target" = "jump";
    ends = 0;
    connectConfig: Record<string, any> | null = null;

    connect(cfg: Record<string, any>) {
      this.connectConfig = cfg;
      this.role = cfg.sock ? "target" : "jump";
      stubs.clients.push(this);
      // ssh2 validates the config inside connect() itself, so e.g. "Cannot parse
      // privateKey" escapes as a synchronous throw, never as an "error" event.
      if (this.role === "target" && stubs.targetOutcome.kind === "throw") throw stubs.targetOutcome.err;
      queueMicrotask(() => {
        if (this.role === "jump") return void this.emit("ready");
        const outcome = stubs.targetOutcome;
        if (outcome.kind === "error") return void this.emit("error", outcome.err);
        if (outcome.kind === "errors") {
          for (const err of outcome.errs) this.emit("error", err);
          if (outcome.thenClose !== false) this.emit("close");
          return;
        }
        this.emit("ready");
      });
      return this;
    }

    end() {
      this.ends++;
      // Real ssh2 end() is idempotent; this models the defensive contract the
      // endJump wrapper exists for -- a second call must not escape as a throw.
      if (stubs.endThrowsOnSecondCall && this.ends > 1) throw new Error("already ended");
      queueMicrotask(() => this.emit("close"));
    }

    forwardOut(_srcIp: string, _srcPort: number, _dstHost: string, _dstPort: number, cb: (e: any, s?: any) => void) {
      queueMicrotask(() => {
        if (stubs.forwardOutError) return cb(stubs.forwardOutError);
        const stream: any = new EE();
        stream.closes = 0;
        stream.close = () => {
          stream.closes++;
        };
        stubs.streams.push(stream);
        cb(null, stream);
      });
    }
  }

  return { Client: FakeClient };
});

// homedir() drives resolveConfig's default key paths. Pin it at a temp path with no
// .ssh so the jump-host resolve inside connectWithProxy never picks up the
// developer's real keys, and so the auth tests see exactly the fixture they set up.
vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, homedir: () => stubs.home };
});

// `ssh -G` is the only impure edge resolveConfig touches here (known_hosts is read
// lazily on the dial path via ssh-keygen, which answers "miss" below).
vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    checkSshAgent: async () => (stubs.diag ? { ...stubs.diag.agent } : actual.checkSshAgent()),
    checkSshKeys: () => (stubs.diag ? { ...stubs.diag.keys } : actual.checkSshKeys()),
    checkSshConfig: (host: string) => (stubs.diag ? { ...stubs.diag.config } : actual.checkSshConfig(host)),
    checkKnownHosts: async (...args: Parameters<typeof actual.checkKnownHosts>) => {
      if (!stubs.diag) return actual.checkKnownHosts(...args);
      stubs.knownHostsChecked.push(args[0]);
      return { ...stubs.diag.knownHosts, message: `${stubs.diag.knownHosts.message} ${args[0]}` };
    },
    runArgs: (cmd: string, args: string[]) => {
      stubs.runArgsCalls.push({ cmd, args });
      if (cmd === "ssh" && args[0] === "-G") {
        return stubs.sshConfigLines === null
          ? { ...(stubs.sshConfigFailure ?? { stdout: "" }), ok: false }
          : { stdout: stubs.sshConfigLines.join("\n"), ok: true };
      }
      if (cmd === "ssh-keygen" && args[0] === "-F") {
        const hit = stubs.knownHosts[args[1]];
        return hit ? { stdout: hit, ok: true } : { stdout: "", ok: false };
      }
      return { stdout: "", ok: false };
    },
  });
});

const {
  clearKnownHostTypeCache,
  CLOSED_BEFORE_HANDSHAKE_MESSAGE,
  clearSshConfigCache,
  connectWithProxy,
  DEFAULT_SFTP_TIMEOUT_MS,
  DEFAULT_SFTP_TRANSFER_TIMEOUT_MS,
  deleteFile,
  downloadFile,
  exec,
  formatDiagnostics,
  listDir,
  makeDir,
  readFile,
  readFileRange,
  resolveConfig,
  statFile,
  uploadFile,
  writeFile,
} = await import("../ssh.js");

// ---------------------------------------------------------------- fixtures

const FIXTURE_ROOT = mkdtempSync(join(tmpdir(), "ssh-mcp-io-"));
afterAll(() => rmSync(FIXTURE_ROOT, { recursive: true, force: true }));
/** Deliberately never created: resolveConfig must find no default keys under it. */
const FAKE_HOME = join(FIXTURE_ROOT, "home");
stubs.home = FAKE_HOME;

// A REAL unencrypted traditional-PEM RSA key: looksLikePrivateKey says yes and ssh2's
// parser accepts it, so resolveConfig folds it in alongside the agent. That is what
// gives the "the password suppressed it" assertions something to suppress. (A fake
// body would now be skipped whenever an agent is configured: ssh2 cannot parse it.)
const PLAIN_KEY = join(FIXTURE_ROOT, "id_plain");
writeFileSync(
  PLAIN_KEY,
  generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey.export({ type: "pkcs1", format: "pem" }),
);

const WINDOWS_AGENT_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";
const FAKE_SOCK = "/tmp/ssh-mcp-io-agent.sock";
const HOST = "io-fixture.test";

const realPlatform = process.platform;
const realAuthSock = process.env.SSH_AUTH_SOCK;

function setEnvironment(opts: { platform: NodeJS.Platform; authSock?: string }) {
  Object.defineProperty(process, "platform", { value: opts.platform, configurable: true });
  if (opts.authSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = opts.authSock;
}

beforeEach(() => {
  stubs.sshConfigLines = null;
  stubs.sshConfigFailure = null;
  stubs.clients.length = 0;
  stubs.streams.length = 0;
  stubs.forwardOutError = null;
  stubs.targetOutcome = { kind: "ready" };
  stubs.endThrowsOnSecondCall = false;
  clearSshConfigCache();
  clearKnownHostTypeCache();
  setEnvironment({ platform: "linux" });
});

afterEach(() => {
  Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
  if (realAuthSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = realAuthSock;
});

// ---------------------------------------------------------------- SFTP fakes

interface SftpProbe {
  stat: string[];
  lstat: string[];
  readFile: string[];
  /** sftp.close(handle) calls: the remote file handle released. */
  closed: number;
  ended: number;
}

/**
 * ssh2 hands back a Stats OBJECT WITH METHODS, and reports `mode` with the file-type
 * bits set (S_IFREG 0o100000, S_IFDIR 0o40000, S_IFLNK 0o120000). Both details are
 * the point of the statFile tests, so the fake reproduces them faithfully instead of
 * handing over a plain bag of booleans that would pass either way.
 */
function ssh2Stats(
  mode: number,
  over: Partial<{ size: number; uid: number; gid: number; mtime: number; atime: number }> = {},
) {
  const type = mode & 0o170000;
  return {
    size: 4096,
    mode,
    uid: 1000,
    gid: 1000,
    mtime: 1_700_000_000,
    atime: 1_700_000_100,
    ...over,
    isFile: () => type === 0o100000,
    isDirectory: () => type === 0o40000,
    isSymbolicLink: () => type === 0o120000,
  };
}

/**
 * A fake SFTPWrapper plus the client that hands it out, with an end() counter.
 *
 * `readFile` is the file's CONTENT (or the error opening it fails with). readFile()
 * reads through open/read/close -- never ssh2's own sftp.readFile, which has no
 * bound for a size-0 file -- so the fake serves the content that way, `chunk` bytes
 * per READ at most. `probe.readFile` records each open.
 */
function fakeSftpClient(opts: {
  stat?: (path: string) => unknown;
  lstat?: (path: string) => unknown;
  readFile?: (path: string) => Buffer | Error;
  chunk?: number;
  /** The Nth read() call (1-based) calls back with this error instead of data. */
  readError?: { call: number; err: Error };
}): {
  client: any;
  probe: SftpProbe;
} {
  const probe: SftpProbe = { stat: [], lstat: [], readFile: [], closed: 0, ended: 0 };
  const open = new Map<string, Buffer>();
  let readCalls = 0;
  const settle = (result: unknown, cb: (err: any, value?: any) => void) => {
    queueMicrotask(() => (result instanceof Error ? cb(result) : cb(undefined, result)));
  };
  const sftp = {
    stat: (path: string, cb: (err: any, stats?: any) => void) => {
      probe.stat.push(path);
      settle(opts.stat?.(path) ?? new Error("stat not stubbed"), cb);
    },
    // statFile calls lstat FIRST (the path's own type), then stat only when that
    // says symlink. With no explicit lstat stub we fall back to the stat stub,
    // which mirrors a real server: for a non-symlink the two calls agree.
    lstat: (path: string, cb: (err: any, stats?: any) => void) => {
      probe.lstat.push(path);
      settle(opts.lstat?.(path) ?? opts.stat?.(path) ?? new Error("lstat not stubbed"), cb);
    },
    readFile: () => {
      throw new Error("readFile() must not use ssh2's unbounded sftp.readFile");
    },
    open: (path: string, _flags: string, cb: (err: any, handle?: Buffer) => void) => {
      probe.readFile.push(path);
      const content = opts.readFile?.(path) ?? new Error("readFile not stubbed");
      if (!(content instanceof Error)) open.set(path, content);
      settle(content instanceof Error ? content : Buffer.from(path), cb);
    },
    read: (h: Buffer, buf: Buffer, off: number, len: number, pos: number, cb: (e: any, n?: number) => void) => {
      readCalls++;
      if (opts.readError && readCalls === opts.readError.call) {
        const { err } = opts.readError;
        return void queueMicrotask(() => cb(err));
      }
      const content = open.get(h.toString()) as Buffer;
      const n = Math.max(0, Math.min(len, opts.chunk ?? Number.POSITIVE_INFINITY, content.length - pos));
      content.copy(buf, off, pos, pos + n);
      // ssh2 reports an SFTP EOF status with NO byte count.
      queueMicrotask(() => cb(undefined, n === 0 ? undefined : n));
    },
    close: (_h: Buffer, cb: () => void) => {
      probe.closed++;
      queueMicrotask(cb);
    },
    end: () => {
      probe.ended++;
    },
  };
  return { client: { sftp: (cb: (err: any, s: any) => void) => cb(null, sftp) } as any, probe };
}

const MB = 1024 * 1024;

// ---------------------------------------------------------------- gap 1

describe("readFile size guard", () => {
  it("refuses an oversize file, names the offset/length escape hatch, and never reads the bytes", async () => {
    const { client, probe } = fakeSftpClient({
      stat: () => ({ size: 3.5 * MB }),
      readFile: () => Buffer.from("should never be read"),
    });

    await expect(readFile(client, "/var/log/huge.log", MB)).rejects.toThrow(
      "File is 3.5 MB, exceeds 1 MB limit. Read it a page at a time with ssh_read_file's offset and length arguments (byte offsets; the file is 3670016 bytes).",
    );
    // The guard is worthless if the transfer already happened: the whole point is
    // that neither a 3.5 MB string nor a 3.5 MB MCP frame is ever materialized.
    expect(probe.readFile).toEqual([]);
    expect(probe.stat).toEqual(["/var/log/huge.log"]);
  });

  it("still ends the SFTP session on the oversize THROW path", async () => {
    // The leak this pins: `finally { sftp.end() }`. Without it every ssh_read_file
    // aimed at a big log burns one SFTP channel on the pooled connection, and the
    // pool keeps that connection warm for another 60s of further attempts.
    const { client, probe } = fakeSftpClient({ stat: () => ({ size: 50 * MB }) });
    await expect(readFile(client, "/var/log/huge.log", MB)).rejects.toThrow(/exceeds/);
    expect(probe.ended).toBe(1);
  });

  it("ends the SFTP session on the stat-failure throw path too", async () => {
    const { client, probe } = fakeSftpClient({ stat: () => new Error("Permission denied") });
    await expect(readFile(client, "/root/secret")).rejects.toThrow(/Permission denied/);
    expect(probe.ended).toBe(1);
  });

  it("ends the SFTP session on the readFile-failure throw path too", async () => {
    const { client, probe } = fakeSftpClient({
      stat: () => ({ size: 10 }),
      readFile: () => new Error("No such file"),
    });
    await expect(readFile(client, "/gone.txt")).rejects.toThrow(/No such file/);
    expect(probe.ended).toBe(1);
  });

  it("a mid-loop READ error rejects, closes the remote handle and ends the session", async () => {
    // Second READ of a multi-chunk file fails (EIO, or the channel dropped).
    const { client, probe } = fakeSftpClient({
      stat: () => ({ size: 10 }),
      readFile: () => Buffer.from("0123456789"),
      chunk: 4,
      readError: { call: 2, err: new Error("EIO") },
    });
    await expect(readFile(client, "/var/log/big.log")).rejects.toThrow("EIO");
    expect(probe.closed).toBe(1);
    expect(probe.ended).toBe(1);
  });

  it("allows a file exactly at the cap -- the comparison is >, not >=", async () => {
    const { client, probe } = fakeSftpClient({
      stat: () => ({ size: MB }),
      readFile: () => Buffer.from("at the limit"),
    });
    await expect(readFile(client, "/var/log/exact.log", MB)).resolves.toBe("at the limit");
    expect(probe.readFile).toEqual(["/var/log/exact.log"]);
    expect(probe.ended).toBe(1);
  });

  it("defaults the cap to 10 MB when no maxBytes is passed", async () => {
    const over = fakeSftpClient({ stat: () => ({ size: 10 * MB + 1 }) });
    await expect(readFile(over.client, "/var/log/app.log")).rejects.toThrow(/exceeds 10 MB limit/);

    const under = fakeSftpClient({ stat: () => ({ size: 10 * MB }), readFile: () => Buffer.from("ok") });
    await expect(readFile(under.client, "/var/log/app.log")).resolves.toBe("ok");
  });

  it("refuses a size-0 special file (/dev/zero, a FIFO) that reads past the cap, after cap+1 bytes", async () => {
    // stat.size is 0 for a device or FIFO, so the stat guard passes; ssh2's own
    // readFile then read until EOF -- never, for /dev/zero -- with no bound at all.
    const endless = Buffer.alloc(50_000, 0);
    const { client, probe } = fakeSftpClient({ stat: () => ({ size: 0 }), readFile: () => endless, chunk: 4096 });
    // A sub-MB cap is stated in KB: `mb(10_000, 0)` used to call it "the 0 MB limit".
    await expect(readFile(client, "/dev/zero", 10_000)).rejects.toThrow(
      /exceeds the 9\.8 KB limit: more than 10000 bytes were read although it reported a size of 0 bytes/,
    );
    expect(probe.ended).toBe(1);
  });

  it("states a cap in the unit that keeps it readable", async () => {
    const sized = (size: number) => fakeSftpClient({ stat: () => ({ size }) }).client;
    await expect(readFile(sized(5000), "/f", 4096)).rejects.toThrow(/exceeds 4 KB limit/);
    await expect(readFile(sized(5000), "/f", 1000)).rejects.toThrow(/exceeds 1000 bytes limit/);
    await expect(readFile(sized(3 * MB), "/f", 1.5 * MB)).rejects.toThrow(/exceeds 1\.5 MB limit/);
    await expect(readFileRange(sized(10), "/f", 0, 2048, 1024)).rejects.toThrow(/exceeds the 1 KB limit for one read/);
  });

  it("switches unit after rounding, and says '1 byte' in the singular", async () => {
    const sized = (size: number) => fakeSftpClient({ stat: () => ({ size }) }).client;
    // 1048566 bytes is 1023.99 KB, which rounds to "1024 KB" -- that is 1 MB.
    await expect(readFile(sized(2 * MB), "/f", MB - 10)).rejects.toThrow(/exceeds 1 MB limit/);
    await expect(readFile(sized(5), "/f", 1)).rejects.toThrow(/File is 5 bytes, exceeds 1 byte limit/);
  });

  it("still reads a size-0 file that is genuinely small (a /proc file)", async () => {
    const { client } = fakeSftpClient({ stat: () => ({ size: 0 }), readFile: () => Buffer.from("cpu 1 2 3\n") });
    await expect(readFile(client, "/proc/stat")).resolves.toBe("cpu 1 2 3\n");
  });

  it("assembles a file served in short READs", async () => {
    const text = "x".repeat(10_000);
    const { client } = fakeSftpClient({
      stat: () => ({ size: 10_000 }),
      readFile: () => Buffer.from(text),
      chunk: 777,
    });
    await expect(readFile(client, "/f")).resolves.toBe(text);
  });

  it("decodes the payload as UTF-8, not a byte-per-char encoding", async () => {
    // Escaped rather than literal so this file stays ASCII on disk like its
    // neighbours; the Buffer below still carries real multi-byte UTF-8.
    const text = "caf\u00e9 -- \u65e5\u672c\u8a9e";
    const { client } = fakeSftpClient({
      stat: () => ({ size: 64 }),
      readFile: () => Buffer.from(text, "utf8"),
    });
    await expect(readFile(client, "/srv/notes.txt")).resolves.toBe(text);
  });
});

describe("readFileRange -- the paged half of ssh_read_file", () => {
  /** An sftp holding `content`, whose read() hands back at most `chunk` bytes per call. */
  function rangeClient(
    content: Buffer,
    chunk = Number.POSITIVE_INFINITY,
    reportedSize = content.length,
    readError?: { call: number; err: Error },
  ) {
    const probe = { reads: [] as Array<[number, number]>, opened: 0, closed: 0, ended: 0 };
    const handle = Buffer.from("h");
    const sftp = {
      stat: (_p: string, cb: (e: any, st?: any) => void) => queueMicrotask(() => cb(undefined, { size: reportedSize })),
      open: (_p: string, _flags: string, cb: (e: any, h?: Buffer) => void) => {
        probe.opened++;
        queueMicrotask(() => cb(undefined, handle));
      },
      read: (_h: Buffer, buf: Buffer, off: number, len: number, pos: number, cb: (e: any, n?: number) => void) => {
        probe.reads.push([pos, len]);
        if (readError && probe.reads.length === readError.call) return void queueMicrotask(() => cb(readError.err));
        // A loop that ignores EOF re-reads forever on microtasks alone, which starves
        // vitest's own timeout; fail loudly instead of hanging the run.
        if (probe.reads.length > 1000)
          return void queueMicrotask(() => cb(new Error("read loop never stopped at EOF")));
        const n = Math.max(0, Math.min(len, chunk, content.length - pos));
        if (n > 0) content.copy(buf, off, pos, pos + n);
        // ssh2 reports an SFTP EOF status with NO byte count.
        queueMicrotask(() => cb(undefined, n === 0 ? undefined : n));
      },
      close: (_h: Buffer, cb: () => void) => {
        probe.closed++;
        queueMicrotask(cb);
      },
      end: () => {
        probe.ended++;
      },
    };
    return { client: { sftp: (cb: (e: any, s: any) => void) => cb(null, sftp) } as any, probe };
  }

  it("returns the requested bytes with the offset, count and file size", async () => {
    const { client, probe } = rangeClient(Buffer.from("0123456789"));
    await expect(readFileRange(client, "/f", 2, 4)).resolves.toEqual({
      text: "2345",
      offset: 2,
      bytesRead: 4,
      size: 10,
    });
    expect(probe.closed).toBe(1);
    expect(probe.ended).toBe(1);
  });

  it("loops over short reads until the page is full", async () => {
    const { client, probe } = rangeClient(Buffer.from("abcdefghij"), 3);
    const page = await readFileRange(client, "/f", 0, 10);
    expect(page.text).toBe("abcdefghij");
    expect(probe.reads.map(([pos]) => pos)).toEqual([0, 3, 6, 9]);
  });

  it("clamps a page that runs past the end of the file", async () => {
    const { client } = rangeClient(Buffer.from("abcdef"));
    const page = await readFileRange(client, "/f", 4, 100);
    expect(page).toEqual({ text: "ef", offset: 4, bytesRead: 2, size: 6 });
  });

  it("an offset at or past the end reads nothing and never opens the file", async () => {
    const { client, probe } = rangeClient(Buffer.from("abc"));
    await expect(readFileRange(client, "/f", 3, 10)).resolves.toEqual({ text: "", offset: 3, bytesRead: 0, size: 3 });
    expect(probe.opened).toBe(0);
    expect(probe.ended).toBe(1);
  });

  it("pages a size-0 /proc file instead of reporting it empty", async () => {
    // stat.size 0 means "unknown" for /proc, not "empty": clamping the page to it
    // returned no bytes for a file a whole read could see.
    const { client, probe } = rangeClient(Buffer.from("MemTotal: 1 kB\n"), Number.POSITIVE_INFINITY, 0);
    const page = await readFileRange(client, "/proc/meminfo", 0, 8);
    // ...and the size is reported as UNKNOWN (absent), not 0: "of 0" next to 8 bytes
    // of data told the caller the file had ended.
    expect(page).toStrictEqual({ text: "MemTotal", offset: 0, bytesRead: 8 });
    expect("size" in page).toBe(false);
    expect(probe.opened).toBe(1);
  });

  it("stops at EOF when a size-0 file is shorter than the page, with no trailing NULs", async () => {
    // /proc/meminfo paged with a length past its real end: the size is unknown, so
    // `want` is the full 64 and only the EOF read (no byte count) ends the loop.
    const content = "MemTotal: 1 kB\n"; // 15 bytes
    const { client, probe } = rangeClient(Buffer.from(content), Number.POSITIVE_INFINITY, 0);
    const page = await readFileRange(client, "/proc/meminfo", 0, 64);
    expect(page).toStrictEqual({ text: content, offset: 0, bytesRead: 15 });
    expect(probe.reads).toEqual([
      [0, 64],
      [15, 49],
    ]);
    expect(probe.closed).toBe(1);
    expect(probe.ended).toBe(1);
  });

  it("reads nothing from a size-0 file paged past its end, and still closes the handle once", async () => {
    const { client, probe } = rangeClient(Buffer.from("MemTotal: 1 kB\n"), Number.POSITIVE_INFINITY, 0);
    const page = await readFileRange(client, "/proc/meminfo", 100, 64);
    expect(page).toStrictEqual({ text: "", offset: 100, bytesRead: 0 });
    expect(probe.opened).toBe(1); // size unknown, so the file IS opened...
    expect(probe.reads).toHaveLength(1); // ...and one EOF read ends it
    expect(probe.closed).toBe(1);
    expect(probe.ended).toBe(1);
  });

  it("a file that shrank after stat returns only the bytes still there", async () => {
    // stat said 10 bytes; by the read only 6 remain.
    const { client, probe } = rangeClient(Buffer.from("abcdef"), Number.POSITIVE_INFINITY, 10);
    const page = await readFileRange(client, "/var/log/rotated.log", 2, 8);
    expect(page).toStrictEqual({ text: "cdef", offset: 2, bytesRead: 4, size: 10 });
    expect(probe.closed).toBe(1);
  });

  it("a mid-loop READ error rejects, closes the handle and ends the session", async () => {
    // A mid-transfer EIO or a dropped channel on a large log: the remote handle and the
    // SFTP channel must not leak on the pooled connection.
    const { client, probe } = rangeClient(Buffer.from("abcdefghij"), 3, 10, { call: 2, err: new Error("EIO") });
    await expect(readFileRange(client, "/var/log/big.log", 0, 10)).rejects.toThrow("EIO");
    expect(probe.reads).toHaveLength(2);
    expect(probe.closed).toBe(1);
    expect(probe.ended).toBe(1);
  });

  it("rejects a length above the per-read cap before touching the remote", async () => {
    const { client, probe } = rangeClient(Buffer.from("abc"));
    await expect(readFileRange(client, "/f", 0, 2 * MB, MB)).rejects.toThrow(/exceeds the 1 MB limit/);
    expect(probe.opened).toBe(0);
  });

  it.each([
    [-1, 10],
    [0, 0],
    [1.5, 10],
  ])("rejects offset=%s length=%s", async (offset, length) => {
    const { client } = rangeClient(Buffer.from("abc"));
    await expect(readFileRange(client, "/f", offset, length)).rejects.toThrow(/must be/);
  });
});

// ---------------------------------------------------------------- gap 2

describe("connectWithProxy jump-client teardown", () => {
  /** A target ResolvedConfig that routes through one bastion. */
  function targetThrough(jump: string) {
    return {
      connectConfig: { host: "target.internal", port: 22, username: "deploy" },
      proxyJump: jump,
    } as any;
  }

  const jumpClient = () => stubs.clients.find((c) => c.role === "jump");
  const targetClient = () => stubs.clients.find((c) => c.role === "target");

  it("ends the jump client when forwardOut is refused (bastion forbids direct-tcpip)", async () => {
    // PermitOpen / AllowTcpForwarding no on the bastion: the SSH session comes up,
    // the channel open does not. Without endJump each attempt leaks a live,
    // authenticated bastion connection that nothing ever closes.
    stubs.forwardOutError = new Error("Channel open failure: administratively prohibited");

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toThrow(/administratively prohibited/);

    expect(jumpClient().ends).toBe(1);
    // The target was never dialed, so the only thing that could leak is the jump.
    expect(targetClient()).toBeUndefined();
  });

  it("ends the jump client when the TARGET dial errors", async () => {
    stubs.targetOutcome = { kind: "error", err: new Error("All configured authentication methods failed") };

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toThrow(/authentication methods failed/);

    expect(jumpClient().ends).toBe(1);
  });

  it("ends the jump client AND closes the channel when the target's connect() throws", async () => {
    // An unparsable privateKey makes ssh2's connect() throw synchronously, before any
    // event can fire, so neither the error nor the close handler ever runs. The
    // throw still rejects the Promise, but without its own teardown the forwarded
    // channel and the authenticated bastion connection behind it stay open.
    stubs.targetOutcome = { kind: "throw", err: new Error("Cannot parse privateKey: Unsupported key format") };

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toThrow(/Cannot parse privateKey/);

    expect(stubs.streams).toHaveLength(1);
    expect(stubs.streams[0].closes).toBe(1);
    expect(jumpClient().ends).toBe(1);
  });

  it("ends the jump client when the target connection later CLOSES", async () => {
    // The documented promise: "jump host connections close when target connection
    // closes". Nothing else in the process is holding the bastion open.
    const client: any = await connectWithProxy(targetThrough("bastion.test"));

    // Not before: a live target must keep its bastion.
    expect(jumpClient().ends).toBe(0);

    client.emit("close");
    expect(jumpClient().ends).toBe(1);
  });

  it("survives an error followed by a close: the jump client is ended exactly once", async () => {
    // ssh2 emits close after error, so BOTH paths reach endJump. It ends the private
    // hop once (as it releases a pooled one once); a second end() -- which this fake
    // makes throw -- must neither run nor escape out of an EventEmitter handler. The
    // close is emitted from the test rather than from the fake's own timer so a throw,
    // if the guard is gone, lands synchronously in the assertion below.
    stubs.endThrowsOnSecondCall = true;
    stubs.targetOutcome = { kind: "error", err: new Error("Connection reset") };

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toThrow(/Connection reset/);
    expect(jumpClient().ends).toBe(1);

    expect(() => targetClient().emit("close")).not.toThrow();
    expect(jumpClient().ends).toBe(1);
  });

  it("ends the TARGET client on a terminal non-auth error while its socket is still open", async () => {
    // "Every failed dial ends its client": an error ssh2 does not follow with close
    // (here a protocol error, and the fake never closes) would otherwise leave it open.
    const err = Object.assign(new Error("Bad packet length"), { level: "protocol" });
    stubs.targetOutcome = { kind: "errors", errs: [err], thenClose: false };

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toThrow(/Bad packet length/);
    expect(targetClient().ends).toBe(1);
    expect(jumpClient().ends).toBe(1);
  });

  it("a bare close after a recoverable agent error is a network failure, not that agent error", async () => {
    // A socket dropped mid-auth: ssh2 emits close with no terminal error. Reporting the
    // earlier agent error made classifySshFailure diagnose a network drop as auth.
    const agentErr = Object.assign(new Error("agent refused operation"), { level: "agent" });
    stubs.targetOutcome = { kind: "errors", errs: [agentErr] };

    const rejection = await connectWithProxy(targetThrough("bastion.test")).catch((e) => e);
    expect(rejection.message).toBe(CLOSED_BEFORE_HANDSHAKE_MESSAGE);
    expect(rejection.level).toBe("client-socket");
  });

  it("ssh2's terminal auth failure after a recoverable agent error still reports the agent error", async () => {
    const agentErr = Object.assign(new Error("Failed to connect to agent"), { level: "agent" });
    const allFailed = Object.assign(new Error("All configured authentication methods failed"), {
      level: "client-authentication",
    });
    stubs.targetOutcome = { kind: "errors", errs: [agentErr, allFailed] };

    await expect(connectWithProxy(targetThrough("bastion.test"))).rejects.toBe(agentErr);
  });

  it("dials the target through the jump and leaves both up on the happy path", async () => {
    const client = await connectWithProxy(targetThrough("bastion.test"));

    expect(jumpClient().ends).toBe(0);
    expect(targetClient()).toBe(client);
    // The target rides the forwarded channel and keeps its own identity.
    expect(targetClient().connectConfig.sock).toBeInstanceOf(EventEmitter);
    expect(targetClient().connectConfig.host).toBe("target.internal");
    expect(jumpClient().connectConfig.host).toBe("bastion.test");
  });

  it("opens no jump client at all when there is no ProxyJump", async () => {
    const resolved = { connectConfig: { host: "direct.internal", port: 22, username: "deploy" } } as any;
    await connectWithProxy(resolved);
    expect(stubs.clients).toHaveLength(1);
    expect(stubs.clients[0].connectConfig.sock).toBeUndefined();
  });
});

// ---------------------------------------------------------------- gap 3

describe("statFile symlink handling -- lstat for TYPE, stat for METADATA", () => {
  // These are the only tests that can tell the two calls apart, so they are what
  // actually pins the fix. Every other statFile test lets lstat fall back to the
  // stat stub, which makes both calls return the same object -- a mutation from
  // lstat to stat is then invisible. Verified: reverting the source to stat-only
  // fails EXACTLY the three tests below and nothing else in the suite.
  const linkStats = () => ({
    size: 11, // a symlink's own "size" is the length of its target path
    mode: 0o120777,
    uid: 0,
    gid: 0,
    mtime: 100,
    atime: 100,
    isFile: () => false,
    isDirectory: () => false,
    isSymbolicLink: () => true,
  });
  const targetDirStats = () => ({
    size: 4096,
    mode: 0o40755,
    uid: 7,
    gid: 8,
    mtime: 900,
    atime: 901,
    isFile: () => false,
    isDirectory: () => true,
    isSymbolicLink: () => false, // stat FOLLOWS the link, so it never reports one
  });

  it("takes isSymbolicLink from lstat, which stat can never report", async () => {
    const { client } = fakeSftpClient({ lstat: linkStats, stat: targetDirStats });
    const result = await statFile(client, "/link");
    expect(result.isSymbolicLink).toBe(true);
    // ...and the target's own type still comes through alongside it.
    expect(result.isDirectory).toBe(true);
  });

  it("takes size and mode from stat -- the TARGET, not the link", async () => {
    const { client } = fakeSftpClient({ lstat: linkStats, stat: targetDirStats });
    const result = await statFile(client, "/link");
    // 4096 (the directory) rather than 11 (the length of the link's path string).
    expect(result.size).toBe(4096);
    expect(result.modeOctal).toBe("0755");
    expect(result.mtime).toBe(900);
    expect(result.uid).toBe(7);
  });

  it("reports a DANGLING symlink instead of failing the call", async () => {
    // stat rejects ENOENT because the target is gone; lstat still describes the link.
    // Before this, ssh_stat on a dangling link just errored.
    // Real ssh2 tags it with the SFTP status: code 2, NO_SUCH_FILE.
    const { client, probe } = fakeSftpClient({
      lstat: linkStats,
      stat: () => Object.assign(new Error("No such file"), { code: 2 }),
    });
    const result = await statFile(client, "/broken");
    expect(result.isSymbolicLink).toBe(true);
    expect(result.size).toBe(11); // falls back to the link's own stats
    expect(result.targetResolved).toBe(false);
    expect(probe.ended).toBe(1); // and the session is still closed
  });

  it("rethrows a status-less error on the target rather than calling the link dangling", async () => {
    // Only NO_SUCH_FILE proves the target is missing. An error with no SFTP status
    // (ssh2 internals, a future message) never checked the target at all.
    const { client, probe } = fakeSftpClient({
      lstat: linkStats,
      stat: () => new Error("Unexpected SFTP response"),
    });
    await expect(statFile(client, "/broken")).rejects.toThrow("Unexpected SFTP response");
    expect(probe.ended).toBe(1);
  });

  it("does not pay a second round-trip for a non-symlink", async () => {
    const { client, probe } = fakeSftpClient({
      lstat: () => ({
        size: 1,
        mode: 0o100644,
        uid: 0,
        gid: 0,
        mtime: 1,
        atime: 1,
        isFile: () => true,
        isDirectory: () => false,
        isSymbolicLink: () => false,
      }),
      stat: () => new Error("stat must not be called for a plain file"),
    });
    const result = await statFile(client, "/plain");
    expect(result.isFile).toBe(true);
    expect(probe.stat).toEqual([]);
    expect(probe.lstat).toEqual(["/plain"]);
  });
});

describe("statFile result shape", () => {
  it("materializes ssh2's type-check METHODS into booleans that survive JSON", async () => {
    // ssh2 exposes isFile/isDirectory/isSymbolicLink as methods. JSON.stringify drops
    // functions, so handing the raw Stats to the MCP layer serializes those keys away
    // -- and in the shape ssh2 actually returns, the whole result reads as `{}`.
    const { client } = fakeSftpClient({ stat: () => ssh2Stats(33188) }); // 0o100644
    const stats = await statFile(client, "/etc/hosts");

    expect(typeof stats.isFile).toBe("boolean");
    expect(typeof stats.isDirectory).toBe("boolean");
    expect(typeof stats.isSymbolicLink).toBe("boolean");
    expect(stats.isFile).toBe(true);
    expect(stats.isDirectory).toBe(false);
    expect(stats.isSymbolicLink).toBe(false);

    // The MCP round trip, asserted directly rather than inferred.
    const overTheWire = JSON.parse(JSON.stringify(stats));
    expect(overTheWire).toEqual(stats);
    expect(Object.keys(overTheWire).sort()).toEqual([
      "atime",
      "gid",
      "isDirectory",
      "isFile",
      "isSymbolicLink",
      "mode",
      "modeOctal",
      "mtime",
      "size",
      "uid",
    ]);
  });

  it("masks the file-type bits out of modeOctal but leaves `mode` raw", async () => {
    // 33188 is what ssh2 reports for a plain 0644 file: S_IFREG (0o100000) is SET.
    // A bare stats.mode.toString(8) would surface "100644" -- not a permission mode.
    const { client } = fakeSftpClient({ stat: () => ssh2Stats(33188) });
    const stats = await statFile(client, "/etc/hosts");

    expect(stats.modeOctal).toBe("0644");
    expect(stats.mode).toBe(33188);
  });

  it("keeps the setuid/sticky bits, which sit outside a 0o777 mask", async () => {
    const suid = fakeSftpClient({ stat: () => ssh2Stats(0o104755) }); // a setuid root binary
    await expect(statFile(suid.client, "/usr/bin/sudo")).resolves.toMatchObject({ modeOctal: "4755", isFile: true });

    const sticky = fakeSftpClient({ stat: () => ssh2Stats(0o41777) }); // /tmp
    await expect(statFile(sticky.client, "/tmp")).resolves.toMatchObject({ modeOctal: "1777", isDirectory: true });
  });

  it("pads modeOctal to four digits", async () => {
    const { client } = fakeSftpClient({ stat: () => ssh2Stats(0o100004) });
    await expect(statFile(client, "/srv/odd")).resolves.toMatchObject({ modeOctal: "0004" });
  });

  it("reports a directory and a symlink by their type bits", async () => {
    const dir = fakeSftpClient({ stat: () => ssh2Stats(0o40755) });
    await expect(statFile(dir.client, "/srv")).resolves.toMatchObject({
      modeOctal: "0755",
      isDirectory: true,
      isFile: false,
      isSymbolicLink: false,
    });

    const link = fakeSftpClient({ stat: () => ssh2Stats(0o120777) });
    await expect(statFile(link.client, "/srv/current")).resolves.toMatchObject({
      modeOctal: "0777",
      isSymbolicLink: true,
      isFile: false,
      isDirectory: false,
    });
  });

  it("carries size, ownership and timestamps through unchanged", async () => {
    const { client, probe } = fakeSftpClient({
      stat: () => ssh2Stats(33188, { size: 12_345, uid: 0, gid: 42, mtime: 1_600_000_000, atime: 1_600_000_500 }),
    });
    await expect(statFile(client, "/etc/hosts")).resolves.toMatchObject({
      size: 12_345,
      uid: 0,
      gid: 42,
      mtime: 1_600_000_000,
      atime: 1_600_000_500,
    });
    expect(probe.ended).toBe(1);
  });

  it("ends the SFTP session on the stat-failure throw path", async () => {
    const { client, probe } = fakeSftpClient({ stat: () => new Error("No such file") });
    await expect(statFile(client, "/nope")).rejects.toThrow(/No such file/);
    expect(probe.ended).toBe(1);
  });
});

// ---------------------------------------------------------------- gap 4

describe("resolveConfig -- the explicit-password short-circuit", () => {
  /** Script `ssh -G` to hand back one usable identity file for this host. */
  function stubIdentityFile(path: string) {
    stubs.sshConfigLines = [`hostname ${HOST}`, "user scripted-user", "port 22", `identityfile ${path}`];
  }

  it("sets password and NEITHER agent nor privateKey on Windows, where the pipe is unconditional", () => {
    // ssh.ts defaults agentSock to the named pipe on win32 with NO service probe, so
    // "no SSH_AUTH_SOCK" is not protection here: only the short-circuit keeps the
    // agent out. Letting it through would offer publickey ahead of password AND
    // change the pool's auth fingerprint, splitting or colliding pooled connections.
    stubIdentityFile(PLAIN_KEY);
    setEnvironment({ platform: "win32" });

    const { connectConfig } = resolveConfig({ host: HOST, password: "s3cret" });

    expect(connectConfig.password).toBe("s3cret");
    expect(connectConfig.agent).toBeUndefined();
    expect(connectConfig.privateKey).toBeUndefined();
  });

  it("the same fixture WITHOUT a password does offer the pipe and the key -- the control", () => {
    // Without this, the assertions above would pass against a fixture that could
    // never have produced an agent or a key in the first place.
    stubIdentityFile(PLAIN_KEY);
    setEnvironment({ platform: "win32" });

    const { connectConfig } = resolveConfig({ host: HOST });

    expect(connectConfig.agent).toBe(WINDOWS_AGENT_PIPE);
    expect(connectConfig.privateKey).toBeInstanceOf(Buffer);
    expect(connectConfig.password).toBeUndefined();
  });

  it("holds on Linux with a live SSH_AUTH_SOCK", () => {
    stubIdentityFile(PLAIN_KEY);
    setEnvironment({ platform: "linux", authSock: FAKE_SOCK });

    const { connectConfig } = resolveConfig({ host: HOST, password: "s3cret" });

    expect(connectConfig.password).toBe("s3cret");
    expect(connectConfig.agent).toBeUndefined();
    expect(connectConfig.privateKey).toBeUndefined();
  });

  it("suppresses an EXPLICIT agent socket too, not just the discovered one", () => {
    stubIdentityFile(PLAIN_KEY);
    setEnvironment({ platform: "linux" });

    const { connectConfig } = resolveConfig({ host: HOST, password: "s3cret", agent: FAKE_SOCK });

    expect(connectConfig.password).toBe("s3cret");
    expect(connectConfig.agent).toBeUndefined();
  });

  it("leaves the rest of the resolved config intact -- the short-circuit is auth-only", () => {
    stubs.sshConfigLines = ["hostname real-host.internal", "user scripted-user", "port 2222"];
    setEnvironment({ platform: "win32" });

    const { connectConfig } = resolveConfig({ host: HOST, password: "s3cret" });

    expect(connectConfig.host).toBe("real-host.internal");
    expect(connectConfig.username).toBe("scripted-user");
    expect(connectConfig.port).toBe(2222);
    expect(typeof connectConfig.hostVerifier).toBe("function");
  });

  it("an empty-string password is NOT treated as a credential -- the agent path runs", () => {
    // Behavior of the falsy `else if (config.password)` check, pinned so a change to
    // `!== undefined` is a deliberate decision rather than an accident.
    stubIdentityFile(PLAIN_KEY);
    setEnvironment({ platform: "win32" });

    const { connectConfig } = resolveConfig({ host: HOST, password: "" });

    expect(connectConfig.password).toBeUndefined();
    expect(connectConfig.agent).toBe(WINDOWS_AGENT_PIPE);
    expect(connectConfig.privateKey).toBeInstanceOf(Buffer);
  });
});

// ---------------------------------------------------------------------------
// Gaps closed one at a time from a coverage sweep, each verified against the
// existing suite first. `stubs.knownHosts` scripts `ssh-keygen -F` per target and
// `stubs.runArgsCalls` records every spawn, which is what makes the two-name
// verifier lookup and the memo observable at all.
// ---------------------------------------------------------------------------

describe("G8 -- the host verifier checks BOTH the alias and the resolved hostname", () => {
  const KEY = Buffer.from("AAAAC3NzaC1lZDI1NTE5AAAAIGrealkeybytes", "base64");
  const line = (name: string) => `${name} ssh-ed25519 ${KEY.toString("base64")}`;

  beforeEach(() => {
    stubs.knownHosts = {};
    stubs.runArgsCalls = [];
    clearKnownHostTypeCache();
    clearSshConfigCache();
  });

  it("accepts when known_hosts answers for the RESOLVED hostname, not the alias", async () => {
    // The real shape: `Host prod` in ssh_config maps to 10.0.0.5, and ssh-keyscan
    // wrote the entry under the address. Looking up only the alias would reject a
    // host the operator has legitimately trusted.
    stubs.sshConfigLines = ["hostname 10.0.0.5", "user deploy", "port 22"];
    stubs.knownHosts = { "10.0.0.5": line("10.0.0.5") };

    const verify = asyncVerifier(resolveConfig({ host: "prod" }).connectConfig.hostVerifier);

    expect(await verify(KEY)).toBe(true);
    // Both spellings were tried -- the alias first, then what `ssh -G` resolved.
    const targets = stubs.runArgsCalls
      .filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-F")
      .map((c) => c.args[1]);
    expect(targets).toContain("prod");
    expect(targets).toContain("10.0.0.5");
  });

  it("accepts when known_hosts answers for the ALIAS instead", async () => {
    stubs.sshConfigLines = ["hostname 10.0.0.5", "user deploy", "port 22"];
    stubs.knownHosts = { prod: line("prod") };

    const verify = asyncVerifier(resolveConfig({ host: "prod" }).connectConfig.hostVerifier);

    expect(await verify(KEY)).toBe(true);
  });

  it("rejects a key that matches NEITHER name, and says which names it looked under", async () => {
    stubs.sshConfigLines = ["hostname 10.0.0.5", "user deploy", "port 22"];
    stubs.knownHosts = { "10.0.0.5": line("10.0.0.5") };

    const resolved = resolveConfig({ host: "prod" });
    const verify = asyncVerifier(resolved.connectConfig.hostVerifier);

    expect(await verify(Buffer.from("a-completely-different-key"))).toBe(false);
    // The rejection names both spellings, so an operator can see where we looked.
    expect(resolved.hostKeyRejection?.current?.message).toContain("for prod / 10.0.0.5");
  });

  it("does not look up the same name twice when the alias IS the hostname", async () => {
    // `ssh -G` echoes the host back as hostname for an unconfigured host, so the two
    // verifier names collapse to one and the second lookup would be pure waste.
    stubs.sshConfigLines = ["hostname web1.test", "user deploy", "port 22"];
    stubs.knownHosts = {};

    const verify = asyncVerifier(resolveConfig({ host: "web1.test" }).connectConfig.hostVerifier);
    await verify(KEY);

    const targets = stubs.runArgsCalls
      .filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-F")
      .map((c) => c.args[1]);
    expect(new Set(targets).size).toBe(targets.length);
  });

  // OpenSSH looks a host up under its HostName only (CheckHostIP adds the IP address,
  // not the alias). The alias entry is kept as a fallback -- ssh_known_hosts_fix used to
  // record under it -- but it must not outvote the HostName's own entry: a leftover
  // `prod` line from when prod pointed elsewhere used to accept that old key at 10.0.0.9.
  const OLD = Buffer.from("AAAAC3NzaC1lZDI1NTE5AAAAIOLDOLDOLDkeybytes", "base64");
  const lineFor = (name: string, key: Buffer) => `${name} ssh-ed25519 ${key.toString("base64")}`;

  it("lets the HostName's entry decide when it has one: an alias entry cannot accept a different key", async () => {
    stubs.sshConfigLines = ["hostname 10.0.0.9", "user deploy", "port 22"];
    stubs.knownHosts = { "10.0.0.9": lineFor("10.0.0.9", KEY), prod: lineFor("prod", OLD) };
    const resolved = resolveConfig({ host: "prod" });
    const verify = asyncVerifier(resolved.connectConfig.hostVerifier);

    expect(await verify(OLD)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("key-mismatch");
    expect(resolved.hostKeyRejection?.current?.message).toContain('ssh-keygen -R "10.0.0.9"');
    expect(await verify(KEY)).toBe(true);
  });

  it("the alias entry still decides when the HostName has none, and can reject there", async () => {
    stubs.sshConfigLines = ["hostname 10.0.0.9", "user deploy", "port 22"];
    stubs.knownHosts = { prod: lineFor("prod", OLD) };
    const verify = asyncVerifier(resolveConfig({ host: "prod" }).connectConfig.hostVerifier);

    expect(await verify(OLD)).toBe(true);
    expect(await verify(KEY)).toBe(false);
  });

  it("on a non-22 port, the HostName's [host]:port entry outranks the alias's", async () => {
    stubs.sshConfigLines = ["hostname 10.0.0.9", "user deploy", "port 2222"];
    stubs.knownHosts = {
      "[10.0.0.9]:2222": lineFor("[10.0.0.9]:2222", KEY),
      "[prod]:2222": lineFor("[prod]:2222", OLD),
    };
    const verify = asyncVerifier(resolveConfig({ host: "prod" }).connectConfig.hostVerifier);

    expect(await verify(OLD)).toBe(false);
    expect(await verify(KEY)).toBe(true);
  });
});

describe("an `ssh -G` that RAN and failed fails the host-key check closed", () => {
  // `ssh -G` names the UserKnownHostsFile, HostKeyAlias and ProxyJump the verifier must
  // use. When ssh is not installed there is no ssh_config to honour, and the old fallback
  // (OpenSSH's default files, the caller's name) is right. But when ssh RAN and failed --
  // a bad option (exit 255), the 10 s timeout on a slow `Match exec` -- the host's config
  // exists and was not read: a host pinned only in a custom UserKnownHostsFile or under a
  // HostKeyAlias looked UNKNOWN, which is trust-always outside strict mode.
  const KEY = Buffer.from("AAAAC3NzaC1lZDI1NTE5AAAAIGrealkeybytes", "base64");

  beforeEach(() => {
    stubs.knownHosts = {};
    clearKnownHostTypeCache();
    clearSshConfigCache();
  });

  it("refuses an unknown host key when ssh -G exited non-zero, naming why", async () => {
    stubs.sshConfigFailure = {
      stdout: "/home/u/.ssh/config line 3: Bad configuration option: usekeychain",
      exitCode: 255,
    };
    const resolved = resolveConfig({ host: "10.0.0.5", password: "x" });
    expect(await asyncVerifier(resolved.connectConfig.hostVerifier)(KEY)).toBe(false);
    expect(resolved.hostKeyRejection?.current?.reason).toBe("ssh-config-unreadable");
    expect(resolved.hostKeyRejection?.current?.message).toContain("Bad configuration option: usekeychain");
    expect(resolved.hostKeyRejection?.current?.message).toContain("ssh -G 10.0.0.5");
  });

  it("refuses it when ssh -G timed out, and keeps refusing while the failure is memoized", async () => {
    stubs.sshConfigFailure = { stdout: "ssh timed out after 10s and was killed" };
    const first = resolveConfig({ host: "10.0.0.5" });
    expect(await asyncVerifier(first.connectConfig.hostVerifier)(KEY)).toBe(false);
    const again = resolveConfig({ host: "10.0.0.5" });
    expect(await asyncVerifier(again.connectConfig.hostVerifier)(KEY)).toBe(false);
    expect(again.hostKeyRejection?.current?.reason).toBe("ssh-config-unreadable");
  });

  it("still accepts a key the default known_hosts pins, and still rejects a mismatch there", async () => {
    stubs.sshConfigFailure = { stdout: "Bad configuration option", exitCode: 255 };
    stubs.knownHosts = { "10.0.0.5": `10.0.0.5 ssh-ed25519 ${KEY.toString("base64")}` };
    const verify = asyncVerifier(resolveConfig({ host: "10.0.0.5" }).connectConfig.hostVerifier);
    expect(await verify(KEY)).toBe(true);
    expect(await verify(Buffer.from("AAAAC3NzaC1lZDI1NTE5AAAAIOLDOLDOLDkeybytes", "base64"))).toBe(false);
  });

  it("refuses it when ssh -G was killed by a signal or overflowed its buffer (no exit code, no timeout note)", async () => {
    // Node reports neither with an exit status, so they used to look like "ssh is not
    // installed". Only a spawn failure (ENOENT) means there is no ssh_config to honour.
    for (const stdout of [
      "Command failed: ssh -G 10.0.0.5",
      "spawnSync ssh ENOBUFS",
      "stdout maxBuffer length exceeded",
      "x".repeat(1024 * 1024),
    ]) {
      clearSshConfigCache();
      stubs.sshConfigFailure = { stdout };
      const resolved = resolveConfig({ host: "10.0.0.5" });
      expect(await asyncVerifier(resolved.connectConfig.hostVerifier)(KEY)).toBe(false);
      expect(resolved.hostKeyRejection?.current?.reason).toBe("ssh-config-unreadable");
    }
  });

  it("keeps the old fallback when ssh is not installed (spawn failure, no exit code)", async () => {
    stubs.sshConfigFailure = { stdout: "spawnSync ssh ENOENT" };
    const resolved = resolveConfig({ host: "10.0.0.5" });
    expect(await asyncVerifier(resolved.connectConfig.hostVerifier)(KEY)).toBe(true);
    expect(resolved.hostKeyRejection?.current).toBeNull();
  });
});

describe("the `ssh -G` memo is bounded", () => {
  // Host, user and port are caller input: a port sweep used to add one memo entry per
  // port for the life of the process.
  it("evicts the least recently used answer past 512 entries", () => {
    clearSshConfigCache();
    stubs.sshConfigLines = ["hostname sweep.test", "port 22"];
    stubs.runArgsCalls = [];
    const sshG = () => stubs.runArgsCalls.filter((c) => c.cmd === "ssh" && c.args[0] === "-G").length;
    for (let port = 1; port <= 513; port++) resolveConfig({ host: "sweep.test", port, password: "x" });
    expect(sshG()).toBe(513);

    resolveConfig({ host: "sweep.test", port: 513, password: "x" }); // still memoized
    expect(sshG()).toBe(513);
    resolveConfig({ host: "sweep.test", port: 1, password: "x" }); // the oldest: evicted
    expect(sshG()).toBe(514);
  });
});

describe("G13 -- the known-host type memo feeding algorithm ordering", () => {
  beforeEach(() => {
    stubs.knownHosts = { "memo.test": "memo.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG" };
    stubs.runArgsCalls = [];
    clearKnownHostTypeCache();
    clearSshConfigCache();
    stubs.sshConfigLines = ["hostname memo.test", "user deploy", "port 22"];
  });

  const keygenSpawns = () => stubs.runArgsCalls.filter((c) => c.cmd === "ssh-keygen" && c.args[0] === "-F").length;

  it("reuses one `ssh-keygen -F` across repeated resolves inside the TTL", async () => {
    // resolveConfig runs on every pool acquire, so without the memo a bastion
    // fronting several targets pays a spawn per call for an answer that cannot differ.
    const a = resolveConfig({ host: "memo.test" });
    await a.applyHostKeyAlgorithms?.();
    const afterFirst = keygenSpawns();
    expect(afterFirst).toBeGreaterThan(0);

    const b = resolveConfig({ host: "memo.test" });
    await b.applyHostKeyAlgorithms?.();

    expect(keygenSpawns()).toBe(afterFirst);
  });

  it("re-reads once the memo is cleared, so a mid-session ssh-keyscan is picked up", async () => {
    const a = resolveConfig({ host: "memo.test" });
    await a.applyHostKeyAlgorithms?.();
    const afterFirst = keygenSpawns();

    clearKnownHostTypeCache(); // stands in for the 5s TTL lapsing
    const b = resolveConfig({ host: "memo.test" });
    await b.applyHostKeyAlgorithms?.();

    expect(keygenSpawns()).toBeGreaterThan(afterFirst);
  });

  it("feeds ORDERING only -- the verifier always re-reads known_hosts itself", async () => {
    // The memo can only ever produce a suboptimal negotiation order, never a wrong
    // accept/reject, because buildHostVerifier does its own lookup on every call.
    const resolved = resolveConfig({ host: "memo.test" });
    const verify = asyncVerifier(resolved.connectConfig.hostVerifier);
    const before = keygenSpawns();

    await verify(Buffer.from("x"));
    const afterFirst = keygenSpawns();
    expect(afterFirst).toBeGreaterThan(before);
    // The SECOND verify must look again too: a memo here would judge a key rotated
    // mid-process (ssh_known_hosts_fix) against the stale entry.
    await verify(Buffer.from("y"));
    expect(keygenSpawns()).toBeGreaterThan(afterFirst);
  });

  it("is bounded least-RECENTLY-used: a hit refreshes an entry so it outlives a newer one", async () => {
    // Distinct hosts with no ssh client (the fallback path): one memo entry per host.
    stubs.sshConfigLines = null;
    const order = (host: string) => resolveConfig({ host }).applyHostKeyAlgorithms?.();
    for (let i = 1; i <= 512; i++) await order(`h${i}.lru.test`);
    await order("h1.lru.test"); // a hit: h1 becomes the most recently used
    await order("h513.lru.test"); // evicts the least recently used -- h2, not h1
    const before = keygenSpawns();
    await order("h1.lru.test");
    expect(keygenSpawns()).toBe(before);
    await order("h2.lru.test");
    expect(keygenSpawns()).toBeGreaterThan(before);
  });
});

describe("G12 -- resolveConfig's username fallback chain", () => {
  beforeEach(() => {
    clearSshConfigCache();
    clearKnownHostTypeCache();
  });

  it("prefers an explicit username over everything else", () => {
    stubs.sshConfigLines = ["hostname u.test", "user fromconfig", "port 22"];
    expect(resolveConfig({ host: "u.test", username: "explicit" }).connectConfig.username).toBe("explicit");
  });

  it("falls back to the ssh_config User when no username is passed", () => {
    stubs.sshConfigLines = ["hostname u.test", "user fromconfig", "port 22"];
    expect(resolveConfig({ host: "u.test" }).connectConfig.username).toBe("fromconfig");
  });

  it("prefers $USER over $USERNAME when ssh_config supplies none", () => {
    // Both are set on a Git-Bash-on-Windows box, and they can disagree.
    stubs.sshConfigLines = ["hostname u.test", "port 22"];
    const priorUser = process.env.USER;
    const priorUsername = process.env.USERNAME;
    process.env.USER = "unix-name";
    process.env.USERNAME = "windows-name";
    try {
      expect(resolveConfig({ host: "u.test" }).connectConfig.username).toBe("unix-name");
    } finally {
      if (priorUser === undefined) delete process.env.USER;
      else process.env.USER = priorUser;
      if (priorUsername === undefined) delete process.env.USERNAME;
      else process.env.USERNAME = priorUsername;
    }
  });

  it('ends at "root" in an env-stripped container with no ssh client', () => {
    // The last-ditch default. Getting it wrong means the SSH server's "Permission
    // denied" names a user the operator never chose, which reads as a key problem.
    stubs.sshConfigLines = null; // `ssh -G` fails outright
    const priorUser = process.env.USER;
    const priorUsername = process.env.USERNAME;
    delete process.env.USER;
    delete process.env.USERNAME;
    try {
      expect(resolveConfig({ host: "u.test" }).connectConfig.username).toBe("root");
    } finally {
      if (priorUser !== undefined) process.env.USER = priorUser;
      if (priorUsername !== undefined) process.env.USERNAME = priorUsername;
    }
  });
});

describe("G14 -- getSftp's rejection path, shared by every SFTP helper", () => {
  /** A client whose sftp() hands back an error, as a server with the subsystem disabled does. */
  const noSftpClient = () =>
    ({
      sftp: (cb: (err: any, s?: any) => void) => cb(new Error("Channel open failure: administratively prohibited")),
    }) as any;

  it("rejects rather than hanging when the SFTP subsystem is refused", async () => {
    await expect(readFile(noSftpClient(), "/etc/hostname")).rejects.toThrow(/administratively prohibited/);
  });

  it("surfaces the same failure through every helper, not just readFile", async () => {
    // One shared getSftp, so a regression here breaks all eight tools at once.
    await expect(writeFile(noSftpClient(), "/tmp/a", "x")).rejects.toThrow(/administratively prohibited/);
    await expect(listDir(noSftpClient(), "/tmp")).rejects.toThrow(/administratively prohibited/);
    await expect(statFile(noSftpClient(), "/tmp/a")).rejects.toThrow(/administratively prohibited/);
  });
});

describe("G9 -- the SFTP helpers reject AND still close the session", () => {
  /** An sftp whose named op fails; everything else is unused. `ended` counts end(). */
  function failingSftp(op: string, err = new Error("Permission denied")) {
    const probe = { ended: 0 };
    const make =
      (name: string) =>
      (...args: unknown[]) => {
        const cb = args[args.length - 1] as (e: any, v?: any) => void;
        queueMicrotask(() => (name === op ? cb(err) : cb(null, undefined)));
      };
    const sftp = {
      writeFile: make("writeFile"),
      readdir: make("readdir"),
      fastPut: make("fastPut"),
      fastGet: make("fastGet"),
      end: () => {
        probe.ended++;
      },
    };
    return { client: { sftp: (cb: (e: any, s: any) => void) => cb(null, sftp) } as any, probe };
  }

  it("writeFile rejects and ends the session", async () => {
    const { client, probe } = failingSftp("writeFile");
    await expect(writeFile(client, "/tmp/a", "x")).rejects.toThrow("Permission denied");
    expect(probe.ended).toBe(1);
  });

  it("listDir rejects and ends the session", async () => {
    const { client, probe } = failingSftp("readdir");
    await expect(listDir(client, "/nope")).rejects.toThrow("Permission denied");
    expect(probe.ended).toBe(1);
  });

  it("uploadFile rejects and ends the session", async () => {
    const { client, probe } = failingSftp("fastPut");
    await expect(uploadFile(client, "/local/a", "/remote/a")).rejects.toThrow("Permission denied");
    expect(probe.ended).toBe(1);
  });

  it("downloadFile rejects and ends the session", async () => {
    const { client, probe } = failingSftp("fastGet");
    await expect(downloadFile(client, "/remote/a", "/local/a")).rejects.toThrow("Permission denied");
    expect(probe.ended).toBe(1);
  });
});

describe("the SFTP helpers have a per-call deadline", () => {
  // readyTimeout bounds only the handshake, and keepalives keep a connection whose
  // sftp subsystem has stalled (hung NFS, a FIFO) looking alive -- so before this a
  // stalled op never returned and held its pool slot forever.
  /** An sftp whose every op accepts the call and never calls back. */
  function stalledSftp() {
    const probe = { ended: 0 };
    const never = () => {};
    const sftp = {
      stat: never,
      lstat: never,
      open: never,
      readdir: never,
      writeFile: never,
      fastPut: never,
      fastGet: never,
      mkdir: never,
      end: () => {
        probe.ended++;
      },
    };
    return { client: { sftp: (cb: (e: any, s: any) => void) => cb(null, sftp) } as any, probe };
  }

  it("rejects a stalled op after its timeout and ends the session exactly once", async () => {
    const { client, probe } = stalledSftp();
    await expect(listDir(client, "/mnt/hung-nfs", 20)).rejects.toThrow(
      "SFTP listing of /mnt/hung-nfs timed out after 20ms",
    );
    expect(probe.ended).toBe(1);
  });

  it("applies to every helper", async () => {
    const cases: Array<[string, (c: any) => Promise<unknown>]> = [
      ["readFile", (c) => readFile(c, "/f", undefined, 10)],
      ["readFileRange", (c) => readFileRange(c, "/f", 0, 1, undefined, 10)],
      ["writeFile", (c) => writeFile(c, "/f", "x", 10)],
      ["uploadFile", (c) => uploadFile(c, "/l", "/r", 10)],
      ["downloadFile", (c) => downloadFile(c, "/r", "/l", 10)],
      ["deleteFile", (c) => deleteFile(c, "/f", 10)],
      ["makeDir", (c) => makeDir(c, "/a/b", true, 10)],
    ];
    for (const [name, run] of cases) {
      const { client, probe } = stalledSftp();
      await expect(run(client), name).rejects.toThrow(/timed out after 10ms/);
      expect(probe.ended, name).toBe(1);
    }
  });

  it("covers a subsystem that never finishes opening, and ends it if it arrives late", async () => {
    let deliver: ((err: any, s: any) => void) | null = null;
    const client = { sftp: (cb: (e: any, s: any) => void) => (deliver = cb) } as any;
    await expect(listDir(client, "/x", 10)).rejects.toThrow(/timed out after 10ms/);
    const late = {
      ended: 0,
      end() {
        this.ended++;
      },
    };
    (deliver as unknown as (e: any, s: any) => void)(null, late);
    await new Promise((r) => setTimeout(r, 0)); // let the getSftp promise settle
    expect(late.ended).toBe(1); // not leaked on the pooled connection
  });

  it("defaults to a generous 120s (metadata) / 600s (transfers)", async () => {
    expect(DEFAULT_SFTP_TIMEOUT_MS).toBe(120_000);
    expect(DEFAULT_SFTP_TRANSFER_TIMEOUT_MS).toBe(600_000);
    vi.useFakeTimers();
    try {
      const { client } = stalledSftp();
      const settled = vi.fn();
      const pending = listDir(client, "/x").then(settled, settled);
      await vi.advanceTimersByTimeAsync(119_999);
      expect(settled).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      await pending;
      expect(settled).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringMatching(/120000ms/) }));
    } finally {
      vi.useRealTimers();
    }
  });

  it("clears the timer when the op completes, so a finished call holds no timer", async () => {
    vi.useFakeTimers();
    try {
      const { client } = fakeSftpClient({ stat: () => ({ size: 2 }), readFile: () => Buffer.from("ok") });
      await expect(readFile(client, "/f")).resolves.toBe("ok");
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("whole-file transfers time out on INACTIVITY, not on total duration", () => {
  /**
   * An sftp whose fastPut / fastGet report a chunk of progress every `stepMs` through
   * the `step` option, `steps` times, then complete -- or, with `stallAfter`, go
   * silent forever instead of completing.
   */
  function transferringSftp(op: "fastPut" | "fastGet", stepMs: number, steps: number, stallAfter = false) {
    const probe = { ended: 0 };
    const transfer = (_a: string, _b: string, opts: { step?: (...a: number[]) => void }, cb: (e?: Error) => void) => {
      let done = 0;
      const tick = () => {
        if (done === steps) return stallAfter ? undefined : cb();
        done++;
        opts.step?.(done * 32768, 32768, steps * 32768);
        setTimeout(tick, stepMs);
      };
      setTimeout(tick, stepMs);
    };
    const sftp = {
      [op]: transfer,
      end: () => {
        probe.ended++;
      },
    };
    return { client: { sftp: (cb: (e: any, s: any) => void) => cb(null, sftp) } as any, probe };
  }

  it.each([
    ["uploadFile", "fastPut" as const, (c: any) => uploadFile(c, "/l", "/r", 1000)],
    ["downloadFile", "fastGet" as const, (c: any) => downloadFile(c, "/r", "/l", 1000)],
  ])("%s survives a transfer far longer than its timeout while bytes keep moving", async (_n, op, run) => {
    vi.useFakeTimers();
    try {
      // 20 chunks, 500ms apart: 10s total against a 1s timeout. A whole-call
      // deadline aborted this at 1s.
      const { client, probe } = transferringSftp(op, 500, 20);
      const settled = vi.fn();
      const pending = run(client).then(() => settled("ok"), settled);
      await vi.advanceTimersByTimeAsync(10_500);
      await pending;
      expect(settled).toHaveBeenCalledWith("ok");
      expect(probe.ended).toBe(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["uploadFile", "fastPut" as const, (c: any) => uploadFile(c, "/l", "/r", 1000)],
    ["downloadFile", "fastGet" as const, (c: any) => downloadFile(c, "/r", "/l", 1000)],
  ])("%s still aborts a transfer that stops making progress", async (_n, op, run) => {
    vi.useFakeTimers();
    try {
      const { client, probe } = transferringSftp(op, 500, 4, true); // moves for 2s, then hangs
      const settled = vi.fn();
      const pending = run(client).then(() => settled("ok"), settled);
      await vi.advanceTimersByTimeAsync(2_900);
      expect(settled).not.toHaveBeenCalled(); // last progress at 2.0s, timeout due at 3.0s
      await vi.advanceTimersByTimeAsync(200);
      await pending;
      expect(settled).toHaveBeenCalledWith(
        expect.objectContaining({ message: expect.stringMatching(/timed out after 1000ms with no transfer progress/) }),
      );
      expect(probe.ended).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["a late failure", new Error("No response from server")],
    ["a late success", undefined],
  ])("ignores a progress step and %s that arrive after the idle timeout", async (_n, lateErr) => {
    // Ending the session on timeout makes ssh2 fail the in-flight fastPut LATE, and a
    // step already queued can still fire. Neither may re-arm the idle timer or settle
    // the call a second time.
    vi.useFakeTimers();
    try {
      let step: (() => void) | undefined;
      let done: ((e?: Error) => void) | undefined;
      const probe = { ended: 0 };
      const sftp = {
        fastPut: (_l: string, _r: string, opts: { step?: () => void }, cb: (e?: Error) => void) => {
          step = opts.step;
          done = cb;
        },
        end: () => {
          probe.ended++;
        },
      };
      const client = { sftp: (cb: (e: any, s: any) => void) => cb(null, sftp) } as any;
      const settled = vi.fn();
      const pending = uploadFile(client, "/l", "/r", 1000).then(() => settled("ok"), settled);
      await vi.advanceTimersByTimeAsync(1000);
      await pending;
      expect(settled).toHaveBeenCalledTimes(1);
      expect(settled).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringMatching(/timed out/) }));
      expect(vi.getTimerCount()).toBe(0);

      step?.(); // a late progress callback
      expect(vi.getTimerCount()).toBe(0); // must not re-arm the idle timer
      done?.(lateErr); // the transfer's own late completion
      await vi.advanceTimersByTimeAsync(5000);
      expect(settled).toHaveBeenCalledTimes(1);
      expect(probe.ended).toBe(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("G10 -- exec rejects on a channel error before the command settles", () => {
  /** A client whose exec hands back a stream that errors instead of closing. */
  function erroringExec(which: "stdout" | "stderr") {
    return {
      exec: (_cmd: string, cb: (err: any, stream?: any) => void) => {
        const stream: any = new EventEmitter();
        stream.stderr = new EventEmitter();
        cb(null, stream);
        queueMicrotask(() => {
          const target = which === "stdout" ? stream : stream.stderr;
          target.emit("error", new Error("Connection lost mid-command"));
        });
      },
    } as any;
  }

  it("rejects when the stdout channel errors", async () => {
    // A dropped connection mid-command. Without this the promise never settles and
    // the tool call hangs until the caller's own timeout.
    await expect(exec(erroringExec("stdout"), "sleep 5")).rejects.toThrow("Connection lost mid-command");
  });

  it("rejects when the stderr channel errors", async () => {
    await expect(exec(erroringExec("stderr"), "sleep 5")).rejects.toThrow("Connection lost mid-command");
  });

  it("propagates an exec() callback error", async () => {
    const client = {
      exec: (_cmd: string, cb: (err: any) => void) => cb(new Error("Session limit reached")),
    } as any;
    await expect(exec(client, "uptime")).rejects.toThrow("Session limit reached");
  });
});

describe("G11 -- formatDiagnostics maps each failing check to its remedy", () => {
  // One scripted broken machine: no agent, no keys, ssh_config fine, host not in
  // known_hosts. The checks are replaced whole (see stubs.diag); the real ones would run
  // ssh-add / ssh-keygen through diagnose.ts's own runArgs, which no stub here reaches.
  // One machine for every test: formatDiagnostics caches the agent and keys checks for 2 s.
  beforeEach(() => {
    stubs.runArgsCalls = [];
    stubs.knownHosts = {};
    stubs.knownHostsChecked = [];
    stubs.diag = {
      agent: { status: "error", message: "SSH_AUTH_SOCK is not set." },
      keys: { status: "error", message: "No SSH keys found in ~/.ssh." },
      config: { status: "ok", message: "fine" },
      knownHosts: { status: "warning", message: "No known_hosts entry for" },
    };
    clearSshConfigCache();
  });
  afterEach(() => {
    stubs.diag = null;
  });

  it("reports exactly the failing checks, in order, each with its own remedy", async () => {
    const { agentStartSuggestion, keyscanCommand } = await import("../diagnose.js");
    const text = await formatDiagnostics("web1.test");
    expect(text.split("\n")).toEqual([
      "[ERROR] SSH Agent: SSH_AUTH_SOCK is not set.",
      "[ERROR] SSH Keys: No SSH keys found in ~/.ssh.",
      "[WARNING] Known Hosts: No known_hosts entry for web1.test",
      `Suggested fixes: ${agentStartSuggestion()} | Generate a key: ssh-keygen -t ed25519 -C "your@email.com" | Add host key: ${keyscanCommand("web1.test")}`,
    ]);
    // An ok check (ssh_config here) adds neither a line nor a fix.
    expect(text).not.toContain("SSH Config");
  });

  it("checks known_hosts for the host it was asked about, not a fixed string", async () => {
    const text = await formatDiagnostics("other.test");
    expect(stubs.knownHostsChecked).toEqual(["other.test"]);
    expect(text).toContain('ssh-keyscan -H "other.test"');
    expect(text).not.toContain("web1.test");
  });
});
