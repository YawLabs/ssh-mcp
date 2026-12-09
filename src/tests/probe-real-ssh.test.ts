import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  classifySshProbe,
  probeConfigText,
  probeKnownHostsFiles,
  probeSshArgs,
  runArgs,
  withProbeConfigFile,
} from "../diagnose.js";
import { ed25519KeyPair } from "./helpers/keys.js";

// ---------------------------------------------------------------------------
// The probe against a REAL ssh client.
//
// Every other probe test fakes execFileSync and checks argv strings. That cannot
// show what the real client does with `UserKnownHostsFile=/dev/null <pins...>` --
// whether the accepted key really lands in the null device, whether the pins stay
// byte-identical, whether some build creates a file called NUL -- nor that real
// OpenSSH wording classifies the way classifySshProbe assumes.
//
// SAFETY: the probe's production argv names ~/.ssh/known_hosts, and OpenSSH expands
// `~` from the passwd entry, not $HOME, so it can never be pointed at a scratch home.
// The argv here comes from the SAME probeSshArgs production uses, with only the pin
// files swapped for temp-dir copies. The developer's real known_hosts is snapshotted
// and checked as a backstop, never written.
//
// HERMETIC like production: the run gets the generated -F file production wraps every
// probe in (withProbeConfigFile + probeConfigText), but with NO Include, so the
// developer's own ~/.ssh/config -- a `Host *` ProxyJump / ProxyCommand, `Match exec`,
// IdentityAgent -- never reroutes or alters the probe to 127.0.0.1. (Without -F, ssh
// reads ~/.ssh/config, whose `~` comes from passwd and cannot be redirected.)
//
// The ssh2 Server runs in a worker thread because runArgs is execFileSync: it blocks
// this thread for the whole ssh run, so a server on this thread could never answer.
// ---------------------------------------------------------------------------

/** Skip reason: the real client is the whole point, so no ssh on PATH means no test. */
const hasSsh = spawnSync("ssh", ["-V"], { stdio: "ignore", windowsHide: true }).status === 0;

const HOST_KEY = ed25519KeyPair();
const OTHER_KEY = ed25519KeyPair();
const ssh2Path = createRequire(import.meta.url).resolve("ssh2");

// Rejects every auth attempt: the probe needs a host key exchange, not a login.
const SERVER_SRC = `
const { parentPort, workerData } = require("node:worker_threads");
const { Server } = require(workerData.ssh2Path);
const server = new Server({ hostKeys: [workerData.hostKey] }, (client) => {
  client.on("error", () => {});
  client.on("authentication", (ctx) => ctx.reject(["publickey"]));
});
server.listen(0, "127.0.0.1", () => parentPort.postMessage(server.address().port));
`;

const REAL_KNOWN_HOSTS = join(homedir(), ".ssh", "known_hosts");
const snapshot = (p: string): string | null => (existsSync(p) ? readFileSync(p, "latin1") : null);
const nulEntries = (): string[] => readdirSync(process.cwd()).filter((n) => n.toLowerCase() === "nul");

describe.skipIf(!hasSsh)(
  `probeSshArgs against a real ssh client${hasSsh ? "" : " (skipped: no `ssh` on PATH)"}`,
  () => {
    let worker: Worker;
    let port: number;
    let realKnownHostsBefore: string | null;
    let nulBefore: string[];
    let dir: string;
    let pinA: string;
    let pinB: string;

    beforeAll(async () => {
      realKnownHostsBefore = snapshot(REAL_KNOWN_HOSTS);
      nulBefore = nulEntries();
      worker = new Worker(SERVER_SRC, { eval: true, workerData: { ssh2Path, hostKey: HOST_KEY.private } });
      port = await new Promise<number>((resolve, reject) => {
        worker.once("message", resolve);
        worker.once("error", reject);
      });
    });

    afterAll(async () => {
      await worker?.terminate();
      // Backstop: the real file was never in the argv, so it must be exactly as found.
      expect(snapshot(REAL_KNOWN_HOSTS)).toBe(realKnownHostsBefore);
    });

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "ssh-mcp-probe-"));
      // Forward slashes: the list is whitespace-separated and both ssh builds take C:/...
      pinA = join(dir, "known_hosts").replace(/\\/g, "/");
      pinB = join(dir, "known_hosts2").replace(/\\/g, "/");
      return () => rmSync(dir, { recursive: true, force: true });
    });

    const entry = (pub: string) => `[127.0.0.1]:${port} ${pub}\n`;
    /** The last run's argv and -F text, for the hermeticity test below. */
    let last: { args: string[]; config: string; cfg: string | undefined } = { args: [], config: "", cfg: undefined };
    // Production's shape: probeSshArgs(..., -F <generated file>), the file holding the same
    // options; no Include, so no operator config is read. No safe temp path: plain argv.
    const run = (user: readonly string[], strict: boolean, global: readonly string[] = []) => {
      const config = probeConfigText([], user, strict, global);
      return withProbeConfigFile(config, (cfg) => {
        const args = probeSshArgs("127.0.0.1", port, user, strict, cfg, global);
        last = { args, config, cfg };
        const { ok, stdout } = runArgs("ssh", args);
        return { ok, stdout, outcome: classifySshProbe(ok, stdout) };
      });
    };
    const probe = (strict: boolean) => run([pinA, pinB], strict);

    it("runs with production's generated -F file, which Includes no operator config", (ctx) => {
      probe(false);
      // No shell-safe temp dir on this machine: run() fell back to plain argv, as
      // production does, so there is no -F file to check.
      if (last.cfg === undefined) ctx.skip();
      expect(last.args).toContain("-F");
      expect(last.config).not.toMatch(/^Include /m);
      expect(last.config).toMatch(/^StrictHostKeyChecking accept-new$/m);
    });

    it("discards an accepted unknown key into the first-listed /dev/null and leaves every pin file untouched", () => {
      // pinA exists with an unrelated entry; pinB does not exist at all.
      const unrelated = "unrelated.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnrelatedUnrelatedUnrelatedUnrelated00\n";
      writeFileSync(pinA, unrelated);

      const r = probe(false);

      // accept-new took the key and went on to auth, which the server refuses.
      expect(r.outcome, r.stdout).toBe("permission-denied");
      expect(readFileSync(pinA, "latin1")).toBe(unrelated);
      expect(readFileSync(pinA, "latin1")).not.toContain(`[127.0.0.1]:${port}`);
      expect(existsSync(pinB)).toBe(false);
      // MSYS ssh writes a relative `NUL` file when given NUL instead of /dev/null.
      expect(nulEntries()).toEqual(nulBefore);
    });

    it("strict mode refuses an unpinned host as host-key-unknown on real OpenSSH wording", () => {
      const r = probe(true);
      expect(r.ok).toBe(false);
      expect(r.stdout).toMatch(/host key is known for/);
      expect(r.outcome, r.stdout).toBe("host-key-unknown");
      expect(existsSync(pinA)).toBe(false);
      expect(existsSync(pinB)).toBe(false);
    });

    it.each([
      ["strict", true],
      ["accept-new", false],
    ])("a pinned-then-changed key is host-key-mismatch (%s) and the pin is not rewritten", (_label, strict) => {
      const stale = entry(OTHER_KEY.public);
      writeFileSync(pinB, stale); // the LAST listed file: every pin file is read, not just the first

      const r = probe(strict);

      expect(r.ok).toBe(false);
      expect(r.outcome, r.stdout).toBe("host-key-mismatch");
      expect(readFileSync(pinB, "latin1")).toBe(stale);
      expect(existsSync(pinA)).toBe(false);
    });

    it("a correctly pinned key passes the host-key check (strict) and reaches auth", () => {
      const pinned = entry(HOST_KEY.public);
      writeFileSync(pinA, pinned);

      const r = probe(true);

      expect(r.outcome, r.stdout).toBe("permission-denied");
      expect(readFileSync(pinA, "latin1")).toBe(pinned);
    });

    // The probe reads the files ssh -G named for the target (probeKnownHostsFiles): a
    // path with a space goes in double-quoted, and the GlobalKnownHostsFile list is read
    // too. Both must reach the real client intact, or the probe and the advice disagree.
    describe("the target's configured files, as probeKnownHostsFiles spells them", () => {
      let spaced: string;
      let global: string;
      beforeEach(() => {
        const sub = join(dir, "kh dir");
        mkdirSync(sub);
        spaced = join(sub, "hosts");
        global = join(dir, "ssh_known_hosts");
      });
      const probeFiles = (strict: boolean) => {
        const words = probeKnownHostsFiles({ user: [{ path: spaced }], global: [{ path: global }] });
        if (!words) throw new Error("no words");
        return run(words.user, strict, words.global);
      };

      it("a changed key in a file whose path has a space is a mismatch; that file is not rewritten", () => {
        const stale = entry(OTHER_KEY.public);
        writeFileSync(spaced, stale);
        const r = probeFiles(false);
        expect(r.outcome, r.stdout).toBe("host-key-mismatch");
        expect(readFileSync(spaced, "latin1")).toBe(stale);
      });

      it("a key pinned there passes strict mode", () => {
        writeFileSync(spaced, entry(HOST_KEY.public));
        expect(probeFiles(true).outcome).toBe("permission-denied");
      });

      it("a key pinned only in the global file passes strict mode; nothing is written", () => {
        writeFileSync(global, entry(HOST_KEY.public));
        const r = probeFiles(true);
        expect(r.outcome, r.stdout).toBe("permission-denied");
        expect(existsSync(spaced)).toBe(false);
      });

      // The probe reads GlobalKnownHostsFile instead of pointing it at /dev/null. That is
      // safe because OpenSSH writes new keys (accept-new) and hostkeys-update changes
      // only to the FIRST UserKnownHostsFile (/dev/null here), never to a global file --
      // measured here against an EXISTING global file, which must stay byte-identical.
      it("accept-new against an existing global file without the host: the global file is not written", () => {
        const unrelated =
          "unrelated.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnrelatedUnrelatedUnrelatedUnrelated00\n";
        writeFileSync(global, unrelated);
        const r = probeFiles(false);
        expect(r.outcome, r.stdout).toBe("permission-denied");
        expect(readFileSync(global, "latin1")).toBe(unrelated);
        expect(existsSync(spaced)).toBe(false);
      });

      it("a changed key in the global file is a mismatch, and the global file is not rewritten", () => {
        const stale = entry(OTHER_KEY.public);
        writeFileSync(global, stale);
        const r = probeFiles(false);
        expect(r.outcome, r.stdout).toBe("host-key-mismatch");
        expect(readFileSync(global, "latin1")).toBe(stale);
        expect(existsSync(spaced)).toBe(false);
      });

      it("accept-new with no pin anywhere: accepted, and nothing is written to either file", () => {
        const r = probeFiles(false);
        expect(r.outcome, r.stdout).toBe("permission-denied");
        expect(existsSync(spaced)).toBe(false);
        expect(existsSync(global)).toBe(false);
      });
    });
  },
);

describe("runArgs against a real child that outlives its timeout", () => {
  it("reports the kill as a timeout the probe classifier recognises", () => {
    const start = Date.now();
    const r = runArgs(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { timeoutMs: 300 });

    expect(Date.now() - start).toBeLessThan(5000);
    expect(r.ok).toBe(false);
    expect(r.stdout).toContain("timed out after 0.3s and was killed");
    expect(classifySshProbe(false, r.stdout)).toBe("timed-out");
  });
});
