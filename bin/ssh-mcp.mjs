#!/usr/bin/env node
/**
 * Runtime launcher for @yawlabs/ssh-mcp.
 *
 * Runs the server on Node, or on the oam runtime (https://oamjs.org) when one
 * is available at or above the floor below. `auto` (the default) prefers the
 * newest usable oam and falls back to Node; SSH_MCP_RUNTIME=oam demands oam,
 * =node demands Node. The launcher never serves on an oam older than the floor.
 *
 * AUTO PREFERS OAM AGAIN
 * `auto` prefers the newest usable oam and falls back to Node -- its original
 * behaviour. It was switched to Node-only by AUTO_PREFERS_OAM for one release
 * line, because oam 0.20.2 could not do what ordinary SSH setups need; oam 0.21.1
 * closed those gaps (YawLabs/oam#489) and the switch is back on. Everything below
 * describes `auto` discovering or preferring oam. SSH_MCP_RUNTIME=oam and =node
 * are unchanged either way.
 *
 * WHY THE FALLBACK COSTS NOTHING
 * npm has already started Node to run this launcher, so falling back is a
 * plain `import()` of the server into THIS process: no extra spawn, no extra
 * startup, byte-identical to invoking dist/index.js directly. Finding the
 * candidates is stat-only, so a machine without oam never pays for a
 * subprocess.
 *
 * WHAT THE OAM PATH COSTS
 * Reaching oam through an npm `bin` means Node boots first, every oam binary
 * found is asked for its version, and then oam boots to serve -- so the
 * launcher is slower than pointing a host at oam directly. Measured on
 * npmjs-mcp (windows-arm64, n=12 medians, spawn to first MCP initialize):
 * oam 116ms, node 172ms, launcher 243ms. It exists for `npx` convenience.
 *
 * One `oam --version` probe measured 26ms median (n=12, windows-arm64). It is
 * paid once per oam binary found, on every launch that runs discovery and finds
 * one -- including the launches that go on to fall back to Node.
 *
 * For an MCP host config, point straight at oam and skip this file:
 *   { "command": "oam", "args": ["run", "<abs>/dist/index.js"] }
 *
 * WHICH OAM
 * OAM_BIN, when set and usable, is used as given. Otherwise every oam binary
 * discovery can see -- the installed locations, then PATH -- is asked for its
 * version, and the NEWEST one at or above the floor wins; a tie keeps search
 * order. Taking the first binary found instead let a stale copy early in the
 * search order hide a current one later: with oam 0.9.0 installed in ~/.oam/bin
 * and 0.15.2 on PATH, the launcher bound to 0.9.0 because installed locations
 * are searched first.
 *
 * An OAM_BIN that does not exist, is below the floor, or will not run is always
 * named on stderr, and discovery carries on. It used to stop everything: a typo
 * in OAM_BIN meant Node, with no hint why. The discovered binaries that were
 * passed over, and any .cmd/.bat shim on PATH, are named only when NO usable
 * oam is found -- with 0.9.0 installed and 0.23.1 on PATH, stderr stays empty.
 *
 * ALREADY RUNNING ON OAM
 * A host can resolve this package's `bin` and launch `oam run <this file>`
 * instead of `node <this file>` -- Yaw MCP does, and so does oam's sidecar
 * regression matrix. This launcher used to discover oam and spawn it anyway,
 * so one server cost two runtime boots: measured on Windows, oam.exe with a
 * NESTED oam.exe + conhost.exe underneath it. When `process.versions.oam`
 * clears the floor, the server is imported into THIS process exactly as the
 * Node fallback is -- no discovery, no `oam --version` probe, no second oam.
 * OAM_BIN is a discovery input, so it is not consulted on that path: the host
 * has already chosen which oam runs.
 *
 * Nothing forces a re-spawn on a supported host: the spawn below passes oam no
 * runtime flags -- there is no `--permission` sandbox to apply, see NO SANDBOX
 * HERE -- so serving in-process drops nothing a fresh oam would have applied.
 *
 * A host oam BELOW the floor never serves. It used to, whenever discovery came
 * up empty or found nothing usable. It now hands the server off to the newest
 * usable oam, or to Node found on PATH, or exits with an error when there is
 * neither.
 *
 * That handoff PIPES stdio rather than inheriting it. Before 0.9.0 oam treated
 * `stdio: 'inherit'` as `'pipe'`, so an inherited handoff from such a host
 * connected the child to pipes nobody reads: measured with a real oam 0.8.2
 * host on aws-mcp's launcher, which this one shares, the MCP handshake never
 * answered. Piping the streams explicitly completes it, to both oam and Node. A
 * Node host keeps `inherit`, which hands over the same fds untouched.
 *
 * NO SANDBOX HERE -- DELIBERATELY
 * The purpose of this server is to open outbound SSH to hosts the caller names
 * at run time and run commands there, so the net and child-process grants would
 * both have to be unrestricted, and key material plus known_hosts need the
 * filesystem. Nothing meaningful is left to deny, so `--permission` is not
 * wired up here.
 *
 * MINIMUM OAM VERSION
 * The latest oam release, 0.23.1 -- bump OAM_MIN when oam ships a newer one.
 * Only the current oam is used and verified; an older one is passed over.
 * Verified on 0.23.1 through this launcher, from a Node host (`node
 * bin/ssh-mcp.mjs`, which spawns the discovered oam) and from an oam host (`oam
 * run bin/ssh-mcp.mjs`, served in-process), each under SSH_MCP_RUNTIME=oam and
 * auto: MCP initialize, tools/list (the same 21 tools as on Node) and tools/call
 * on ssh_key_list, ssh_config_lookup and ssh_agent_ensure (which, with the
 * Windows OpenSSH agent service stopped on the test machine, returned the same
 * "not running" error result as on Node). Also measured on
 * 0.23.1 with ssh2 1.17.0 against local ssh2 servers (run on Node and on oam),
 * identical to Node 26.14.0: an ed25519 key file, an ECDSA key file, an RSA key
 * file, a server whose only host key is ed25519, ecdsa-sha2-nistp256 and
 * rsa-sha2-512 host keys, and curve25519-sha256, ecdh-sha2-nistp256 and
 * diffie-hellman-group14-sha256 key exchange all complete an exec; ssh2's probes
 * report eddsaSupported = true and curve25519Supported = true.
 *
 * The floor is not cosmetic. Two things this server does were first fixed in
 * oam 0.18.0, so anyone taking it below that has to answer for both:
 *
 *   1. An explicit child `env` that DELETES a variable. probeAgent
 *      (src/env.ts) runs `ssh-add -l` with SSH_AUTH_SOCK removed, so
 *      Windows ssh-add falls back to the OpenSSH named pipe instead of a stale
 *      Unix-style socket. Up to 0.17.x oam laid an explicit `env` OVER its
 *      startup environment, so the deleted SSH_AUTH_SOCK came back and ssh-add
 *      probed the wrong agent. 0.18.0 makes an explicit `env` replace it, as
 *      Node does (oam CHANGELOG 0.18.0, B4).
 *   2. `net.connect` to a Windows named pipe or a Unix socket path.
 *      resolveConfig's `agentSock` default (src/ssh.ts) hands ssh2 SSH_AUTH_SOCK, or on Windows
 *      `\\.\pipe\openssh-ssh-agent`, and ssh2 dials it with
 *      `new Socket().connect(path)` for every agent-backed connection. Up to
 *      0.17.x oam could not dial either (oam CHANGELOG 0.18.0, F1).
 *
 * What moving to 0.19.1 changed here: oam used to start EVERY child with
 * CREATE_NO_WINDOW and ignore `windowsHide`; 0.19.1 honours `windowsHide` as
 * Node does, so by default a child shares the console (oam CHANGELOG 0.19.1).
 * runArgs (src/diagnose.ts, which also serves env.ts's env-override calls) therefore passes
 * `windowsHide: true` themselves, or every ssh / ssh-add / ssh-keygen probe could
 * flash a console window on Windows.
 *
 * Moving from 0.19.1 to 0.19.5 changed nothing this server depends on: those
 * releases are dns, os, error-shape and argv-parsing fixes plus POSIX extra-fd pipe
 * and EINTR fixes (oam CHANGELOG).
 *
 * Moving on through the 0.20 line changed no code here. Its fixes are rsa /
 * Diffie-Hellman in node:crypto, --max-old-space-size, napi, os.networkInterfaces,
 * cluster, and on Windows a GUI child now opening hidden under `windowsHide` and a
 * spawnSync child joining the kill-on-close job before it runs (oam CHANGELOG
 * 0.20.0-0.20.2). The children here are console programs (ssh, ssh-add,
 * ssh-keygen), which `windowsHide: true` already kept windowless, so the option
 * stays exactly as it is. The crypto side is ssh2's key exchange: measured on
 * 0.20.2, an ssh2 client completed a connection and an exec against a local ssh2
 * server with an RSA host key (rsa-sha2-512) over both ecdh-sha2-nistp256, which
 * is what ssh2 negotiates by default on oam, and diffie-hellman-group14-sha256.
 * Password auth and an RSA private key file both worked, as did password auth
 * against an ECDSA host key.
 *
 * Moving from 0.21.1 to 0.22.0 changed no code here. 0.22.0 moves oam's Node
 * parity target to v26.13.1 (process.version now reports it), removes the APIs
 * Node 26 removed (util.is*, SlowBuffer, the _stream_* builtins, top-level
 * fs.F_OK & co) -- none of which this server or ssh2 1.17 uses (checked by grep
 * of src/ and node_modules/ssh2/lib) -- adds node 26 surface (TLS
 * X25519MLKEM768, crypto.createMac / argon2, --process-timeout), and makes a
 * Windows pipe whose peer has gone close at once rather than 100-200 ms later,
 * which only shortens how long a dead agent pipe lingers (oam CHANGELOG 0.22.0).
 * 0.21.1 itself was an `oam update` alias and release-tooling fixes.
 *
 * Moving from 0.22.0 to 0.23.1 changed no code here. Nothing in 0.23.0 or 0.23.1
 * touches node:crypto, net or pipes, child_process, signals or stdio. 0.23.0 links
 * V8 15.0.245.89 built by YawLabs (process.versions.v8 now ends in -oam, and
 * cached bytecode is recompiled once), holds V8 tasks and I/O until a check
 * phase's timers phase has run (oam #501, an immediate/nextTick ordering fix),
 * waits out the fetch pool's 1 ms reuse window by yielding instead of on a timer
 * (oam #510; this server makes no HTTP requests), and stops `oam install` at the
 * project's package.json. 0.23.1 runs a threadpool callback's V8 tasks in the same
 * poll phase on unix only (oam #503; socket, signal and child-process callbacks
 * and every Windows completion keep their order) plus release-script fixes (oam
 * CHANGELOG 0.23.0, 0.23.1).
 *
 * KNOWN LIMITS ON 0.20.2 -- CLOSED AS OF 0.21.1; kept as history, because the
 * messages and tests that once described them have been reworded and this is what
 * they were about. Four node:crypto gaps in oam 0.20.2, tracked as
 * YawLabs/oam#489, each measured then:
 *   1. crypto.verify (and createPublicKey) threw when handed an Ed25519 PRIVATE
 *      key. ssh2's eddsaSupported probe (ssh2 lib/protocol/constants.js) signs and
 *      then verifies with the private key, so it was false and ssh2 dropped
 *      ed25519 altogether. oam does generate ed25519 keys, sign with them and
 *      verify with the public key; this probe is the whole cause.
 *   2. crypto.diffieHellman was undefined, so ssh2's curve25519Supported probe
 *      was false and curve25519-sha256 key exchange was not offered.
 *   3. generateKeyPairSync('x25519') threw: what curve25519 key exchange
 *      would need next, once 2 is closed.
 *   4. signing with a SEC1 ("EC PRIVATE KEY") PEM threw, and that is the form
 *      ssh2 converts an ECDSA key file to before signing.
 * Measured then against the same local server: fine on Node 22, failing on oam
 * 0.20.2 --
 *   - an ed25519 private key file: connect() threw "Cannot parse privateKey:
 *     Unsupported OpenSSH private key type: ssh-ed25519", agent or not;
 *   - an ECDSA private key file: "Error signing data with key: SEC1 EC private
 *     key format not supported; use PKCS#8";
 *   - a server whose only host key is ed25519: "Handshake failed: no matching
 *     host key format" (ssh-ed25519 absent from ssh2's host key list there).
 * As of oam 0.21.1 all four are fixed and all four cases pass, matching Node 22
 * (measured), and ssh2's own probes report eddsaSupported = true and
 * curve25519Supported = true. That is what allowed AUTO_PREFERS_OAM to return to
 * true and the floor to move off 0.20.2 (to 0.21.1, at the time).
 *
 * Background, long before the current floor: before 0.9.0
 * `child_process.execFile` ran its arguments through a SHELL, `exec` accepted
 * `timeout` and ignored it, `spawnSync` truncated at `maxBuffer` while
 * reporting success, and `stdio: 'inherit'`/`'ignore'` both behaved as
 * `'pipe'`. This server shells out to ssh, ssh-add and ssh-keygen on its main
 * paths, so those were reachable bugs rather than theoretical ones.
 *
 * SELECTION
 *   SSH_MCP_RUNTIME=auto   the default: newest usable oam, else Node. An oam
 *                          host at the floor serves in-process; one below it
 *                          hands off to the newest usable oam, else Node on
 *                          PATH, else exits with an error.
 *                          (With AUTO_PREFERS_OAM = false, `auto` plans exactly
 *                          as `node` does.)
 *   SSH_MCP_RUNTIME=oam    newest usable oam, else exit with an error
 *                          (already running on oam at the floor satisfies it)
 *   SSH_MCP_RUNTIME=node   Node: in THIS process on Node, handed off to Node
 *                          on PATH when THIS process is oam
 *   OAM_BIN=/path/to/oam   use this oam when it is usable, before discovery;
 *                          read only when oam is being looked for (`auto` or
 *                          `oam` on a Node host or a below-floor oam host)
 * The value is trimmed and case-insensitive; anything else behaves like `auto`.
 */

import { execFileSync, spawn } from "node:child_process";
import { existsSync, realpathSync, writeSync } from "node:fs";
import { constants, homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Oldest oam this server runs on: the latest release, the one it is verified on.
 * It must also keep 0.18.0's explicit child `env` that replaces the environment
 * (needed by probeAgent, src/env.ts) and `net` dialing named pipes and Unix
 * sockets (needed by ssh2's agent client, src/ssh.ts). See MINIMUM OAM VERSION
 * above.
 */
const OAM_MIN = [0, 23, 1];

/**
 * Whether `auto` (the default mode) prefers a usable oam over Node.
 *
 * TRUE again as of oam 0.21.1, which closed all four node:crypto gaps that made
 * this false (YawLabs/oam#489). Re-measured on oam 0.23.1 against a local ssh2
 * server, identical to Node 26.14.0: an ed25519 key file, an ECDSA key file, a
 * server whose only host key is ed25519, and curve25519-sha256 key exchange all
 * complete an exec. ssh2's own probes report eddsaSupported = true and
 * curve25519Supported = true there. Also verified through this launcher on 0.23.1:
 * MCP initialize, tools/list (the same 21 tools) and tools/call on ssh_key_list,
 * ssh_config_lookup and ssh_agent_ensure (the last returning the same "agent
 * service not running" error result as on Node, the service being stopped there).
 *
 * It was FALSE while 0.20.2 was the floor: crypto.verify threw on an Ed25519
 * private key, which turns off ssh2's ed25519 support, and signing with a SEC1 EC
 * private key threw, so ssh_exec failed for ed25519 and ECDSA key files and for
 * ed25519-only servers.
 *
 * Flip back to false only against a measured regression on the floor release --
 * and note that the "KNOWN LIMITS ON 0.20.2" block above no longer applies to the
 * current floor; 0.20.2 is now merely an older release the launcher passes over.
 */
const AUTO_PREFERS_OAM = true;

/**
 * Bound on each `oam --version` probe. A healthy oam answers in milliseconds;
 * the bound only exists so a wedged binary on PATH cannot hang the launch.
 */
const VERSION_PROBE_TIMEOUT_MS = 5_000;

// Two forms, deliberately. `import()` on Windows REJECTS a bare `C:\...` path
// with ERR_UNSUPPORTED_ESM_URL_SCHEME (it reads `c:` as a protocol), so the
// in-process fallback must use the file:// URL. spawn() needs a real path.
const SERVER_URL = new URL("../dist/index.js", import.meta.url);
const SERVER_ENTRY = fileURLToPath(SERVER_URL);
const isWin = process.platform === "win32";
const exe = isWin ? "oam.exe" : "oam";

/** Identity for de-duplicating paths: resolved, and case-folded on Windows. */
function pathKey(p) {
  let key = p;
  try {
    key = realpathSync(p);
  } catch {
    // Unresolvable: fall back to the literal path.
  }
  return isWin ? key.toLowerCase() : key;
}

/**
 * PATH's directory entries, in order.
 *
 * POSIX: a plain split on `:`, empty entries dropped. Quotes and whitespace are
 * ordinary filename characters there, so ' ' and '"/opt/x"' are kept.
 *
 * Windows: parsed the way libuv's search_path (win/process.c) parses it, which
 * is the lookup Node's own spawn('node') runs. A quote (`"` or `'`) is special
 * ONLY when it opens an entry: the entry then runs to the matching quote (a `;`
 * in between is part of it), or to the end of PATH if none follows, and on to
 * the next `;`. After slicing, one leading and one trailing quote are stripped.
 * So `"C:\Program Files\nodejs"` is the directory C:\Program Files\nodejs -- a
 * raw split used to keep the quotes, existsSync missed it, and discovery
 * silently skipped a directory Node itself resolves through. A stray quote
 * mid-entry or at an entry's end does NOT open quoting, so it can never swallow
 * the entries after it (an earlier toggle-on-every-quote parser did, and hid
 * the rest of PATH). cmd.exe differs from libuv on stray, single and empty
 * quotes; libuv is the reference because it is what this process's own spawns
 * use. Empty and blank entries are dropped (an empty one would mean the cwd).
 * A trailing backslash and an unexpanded %VAR% are left as written: join()
 * copes with the first, and the second simply does not exist on disk.
 */
function pathEntries(value, win) {
  if (!win) return value.split(":").filter(Boolean);
  const isQuote = (ch) => ch === '"' || ch === "'";
  const entries = [];
  let start = 0;
  while (start <= value.length) {
    let scanFrom = start;
    if (isQuote(value[start])) {
      const close = value.indexOf(value[start], start + 1);
      scanFrom = close === -1 ? value.length : close;
    }
    let end = value.indexOf(";", scanFrom);
    if (end === -1) end = value.length;
    let entry = value.slice(start, end);
    if (isQuote(entry[0])) entry = entry.slice(1);
    if (isQuote(entry[entry.length - 1])) entry = entry.slice(0, -1);
    if (entry.trim() !== "") entries.push(entry);
    start = end + 1;
  }
  return entries;
}

/**
 * Every oam binary discovery can see, in search order, de-duplicated. Stat-only,
 * never a subprocess -- PATH is resolved manually rather than by spawning
 * `which`/`where`.
 *
 * Installed locations come BEFORE PATH, so when two binaries report the same
 * version the installed copy wins the tie. Someone who develops oam itself
 * usually has oam/target/release on PATH, and cargo replaces that binary
 * underneath running processes; the installed copy is the release the user
 * actually installed. Both forms are checked on Windows: the installer defaults
 * to %LOCALAPPDATA%\oam\bin there, but oam's docs name ~/.oam/bin first.
 *
 * OAM_INSTALL_DIR, when set, is searched before both. It is the installer's
 * install target (oam docs/cli-reference.md), so an oam put somewhere custom and
 * left off PATH is still found -- this comment used to say it "can pick either"
 * default while the code never read it.
 *
 * Windows: `.exe` ONLY -- deliberately narrower than PATHEXT. Node refuses to
 * run a .cmd/.bat through execFile/spawn without `shell: true` (EINVAL, and for
 * spawn it throws SYNCHRONOUSLY rather than emitting 'error'), so walking the
 * full PATHEXT list would hand back a path this launcher cannot execute. A
 * skipped shim is still named on stderr when no usable oam is found -- see
 * findOamShim.
 */
function discoverOamPaths() {
  const installed = [join(homedir(), ".oam", "bin", exe)];
  if (isWin) {
    installed.unshift(join(process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"), "oam", "bin", exe));
  }
  if (process.env.OAM_INSTALL_DIR) installed.unshift(join(process.env.OAM_INSTALL_DIR, exe));
  const onPath = pathEntries(process.env.PATH ?? "", isWin).map((dir) => join(dir, exe));
  const seen = new Set();
  const found = [];
  for (const candidate of [...installed, ...onPath]) {
    if (!existsSync(candidate)) continue;
    const key = pathKey(candidate);
    if (seen.has(key)) continue;
    seen.add(key);
    found.push(candidate);
  }
  return found;
}

/**
 * Write a diagnostic to stderr synchronously, so a following process.exit
 * cannot truncate it.
 *
 * Not a bare writeSync: that call can short-write (it returns a byte count) and
 * on macOS it can throw EAGAIN, because Node makes a piped stderr non-blocking
 * there rather than blocking the write. Loop over the remaining bytes, and if
 * stderr turns out to be unusable give up quietly -- failing to print a
 * diagnostic is not worth crashing a stdio server over.
 *
 * Genuinely synchronous: writeSync is imported statically. It used to be an async
 * function that began with `await import("node:fs")`, so a caller that did not
 * await it before process.exit would print nothing -- the failure this exists to
 * prevent.
 */
function errSync(message) {
  const buf = Buffer.from(message);
  let off = 0;
  for (let attempts = 0; off < buf.length && attempts < 1000; attempts++) {
    try {
      off += writeSync(2, buf, off, buf.length - off);
    } catch (err) {
      if (err?.code !== "EAGAIN") return;
      // Pipe is full and the reader has not drained yet -- retry.
    }
  }
}

/**
 * Version text -> [major, minor, patch], or null when it holds no version.
 * A pre-release suffix (0.9.0-rc.1) truncates to its base version.
 *
 * Shared by the two places a version is read -- a discovered binary's
 * `oam --version` banner ("oam 0.15.1", via oamBanner) and the host's own
 * `process.versions.oam` ("0.15.1") -- so they cannot disagree about what a
 * version string means, or which floor it has to clear.
 */
function parseVersion(text) {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(text);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/**
 * `oam --version` output -> [major, minor, patch], or null unless it carries
 * oam's own banner ("oam 0.23.1" at the start of a line). Any x.y.z is NOT
 * enough: an OAM_BIN (or an oam.exe on disk) that is really another program --
 * node prints "v22.22.2" -- would clear the floor, and the launcher would then
 * spawn `<it> run dist/index.js`, which dies with no Node fallback because the
 * spawn itself succeeded. process.versions.oam needs no banner: only oam sets it.
 */
function oamBanner(text) {
  const m = /^oam\s+(\d+\.\d+\.\d+)/m.exec(text);
  return m ? parseVersion(m[1]) : null;
}

/** `oam --version` -> [major, minor, patch], or null when it cannot be read. */
function oamVersion(cmd) {
  try {
    const out = execFileSync(cmd, ["--version"], {
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: VERSION_PROBE_TIMEOUT_MS,
      windowsHide: true,
    });
    return oamBanner(out);
  } catch {
    // Not executable, wrong arch, wedged, or deleted since the stat. Caller degrades.
    return null;
  }
}

/** True when `v` is at least `min`, comparing major/minor/patch in order. */
function atLeast(v, min) {
  if (!v) return false;
  for (let i = 0; i < min.length; i++) {
    if (v[i] > min[i]) return true;
    if (v[i] < min[i]) return false;
  }
  return true;
}

/**
 * The newest candidate at or above the floor, or null. `candidates` is
 * `{ path, version }[]` in search order, `version` null when unreadable.
 * Strictly-greater replaces, so a tie keeps the earlier candidate.
 *
 * Pure on purpose, like runtimePlan: the choice is testable without binaries.
 */
function pickNewest(candidates) {
  let best = null;
  for (const candidate of candidates) {
    if (!atLeast(candidate.version, OAM_MIN)) continue;
    if (!best || !atLeast(best.version, candidate.version)) best = candidate;
  }
  return best;
}

/**
 * Where the server runs, decided BEFORE any discovery:
 *   "in-process"   import it into THIS process
 *   "discover"     choose an oam and spawn it, or fall back to Node
 *   "handoff-node" hand it off to Node on PATH: THIS process is an oam, and
 *                  Node was asked for, by SSH_MCP_RUNTIME=node
 *
 * `auto`, and any value that is neither `oam` nor `node`, prefers oam: on an oam
 * host at or above the floor it serves in-process, and otherwise it plans
 * "discover" -- choose an oam and spawn it, falling back to Node when there is
 * none. That is what AUTO_PREFERS_OAM = true restores.
 *
 * `hostOam` is `process.versions.oam`: oam's own key, absent on Node. An oam
 * host whose version cannot be read is treated as below the floor -- it never
 * proved it is a supported oam -- and a host below the floor takes the
 * discovery path, whose every outcome on an oam host is a spawn or an error
 * exit, never an in-process serve. The floor is OAM_MIN itself, not a parameter, so a host oam
 * and a discovered one can never be held to different minimums. There is no
 * sandbox input because this launcher has no sandbox; see ALREADY RUNNING ON
 * OAM above for why nothing else forces a spawn.
 *
 * Pure on purpose: every input is passed in, so the whole decision is testable
 * without booting a runtime.
 */
function runtimePlan({ mode, hostOam }) {
  const onOam = hostOam !== undefined;
  if (mode === "node") return onOam ? "handoff-node" : "in-process";
  if (mode !== "oam" && AUTO_PREFERS_OAM === false) return onOam ? "handoff-node" : "in-process";
  return atLeast(parseVersion(hostOam ?? ""), OAM_MIN) ? "in-process" : "discover";
}

/**
 * An oam-named .cmd/.bat on PATH: a real install in a shape this launcher
 * cannot spawn. Looked up only when no usable oam was found, and then reported
 * rather than ignored, because "no oam binary was found" reads as "install oam"
 * -- the one thing that will not help. An npm-style install puts `oam.cmd` on
 * PATH, and staying silent about it sends someone to reinstall an oam they
 * already have. With a usable oam.exe chosen, the shim goes unmentioned: nothing
 * degraded. Windows only; there is no such shim concept on POSIX.
 */
function findOamShim() {
  if (!isWin) return null;
  for (const dir of pathEntries(process.env.PATH ?? "", isWin)) {
    for (const ext of [".cmd", ".bat"]) {
      const candidate = join(dir, `oam${ext}`);
      if (existsSync(candidate)) return candidate;
    }
  }
  return null;
}

/**
 * Oldest Node the server supports: package.json `engines.node` (">=18"). A
 * stale Node earlier on PATH must not be the one an oam host hands off to.
 */
const NODE_MIN = [18, 0, 0];

/**
 * `node --version` output -> [major, minor, patch], or null unless it carries
 * Node's own shape ("v22.22.2" at the start of a line) -- the counterpart of
 * oamBanner, so an oam (or anything else) named node.exe does not pass as Node.
 */
function nodeBanner(text) {
  const m = /^v(\d+\.\d+\.\d+)/m.exec(text);
  return m ? parseVersion(m[1]) : null;
}

/** `node --version` -> [major, minor, patch], or null when it cannot be read. */
function nodeVersion(cmd) {
  try {
    const out = execFileSync(cmd, ["--version"], {
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: VERSION_PROBE_TIMEOUT_MS,
      windowsHide: true,
    });
    return nodeBanner(out);
  } catch {
    // Not executable, wrong arch, wedged, or deleted since the stat.
    return null;
  }
}

/**
 * A Node binary on PATH, or null. Used only when THIS process is oam, so the
 * `--version` probe of each candidate costs nothing on the common path.
 *
 * The first node at or above NODE_MIN wins. One that REPORTS an older version is
 * skipped: it would load the server and fail on an API it lacks. One whose
 * version cannot be read is not proven stale, so it is kept as a last resort
 * after every readable candidate -- spawning it names it on stderr ("failed to
 * launch Node at ..."), which says more than "no Node was found on PATH".
 */
function findNodeOnPath() {
  const name = isWin ? "node.exe" : "node";
  const seen = new Set();
  let unreadable = null;
  for (const dir of pathEntries(process.env.PATH ?? "", isWin)) {
    const candidate = join(dir, name);
    if (!existsSync(candidate)) continue;
    const key = pathKey(candidate);
    if (seen.has(key)) continue;
    seen.add(key);
    const version = nodeVersion(candidate);
    if (atLeast(version, NODE_MIN)) return candidate;
    if (!version && !unreadable) unreadable = candidate;
  }
  return unreadable;
}

/**
 * Why a candidate was passed over, for stderr.
 *
 * Two different causes, and they need different remedies. A null `version` is
 * NOT "old": oamVersion returns null when the binary could not be run at all
 * (not executable, wrong arch, wedged, deleted between the stat and the probe)
 * or when its --version output did not parse. Telling that user to
 * `oam self-update` sends them after the one cause it definitely is not, so the
 * wording splits here, and so does the remedy in `remedyFor`.
 */
function unusableReason(path, version, label = path) {
  const min = OAM_MIN.join(".");
  return version
    ? `${label} is oam ${version.join(".")}, older than ${min}`
    : `${label} could not be run, or did not report a version this launcher understands`;
}

/**
 * Choose the oam to spawn: a usable OAM_BIN, else the newest usable discovered
 * binary. Returns the choice (or null) plus what stderr needs:
 *   overrideNote  why OAM_BIN was passed over, or null
 *   skipped       why each discovered binary was passed over, when none was chosen
 *   passedOver    the `version` of every existing binary rejected (OAM_BIN
 *                 included), so a hard failure can name the right remedy
 *   overrideMissing  OAM_BIN was set to a path that does not exist
 */
function chooseOam() {
  const override = process.env.OAM_BIN;
  let overrideNote = null;
  let overrideMissing = false;
  const passedOver = [];
  if (override) {
    if (!existsSync(override)) {
      overrideNote = `OAM_BIN=${override} does not exist`;
      overrideMissing = true;
    } else {
      const version = oamVersion(override);
      if (atLeast(version, OAM_MIN)) {
        return { chosen: { path: override, version }, overrideNote, skipped: [], passedOver, overrideMissing };
      }
      overrideNote = unusableReason(override, version, `OAM_BIN=${override}`);
      passedOver.push(version);
    }
  }
  const overrideKey = override ? pathKey(override) : null;
  const candidates = discoverOamPaths()
    .filter((path) => pathKey(path) !== overrideKey)
    .map((path) => ({ path, version: oamVersion(path) }));
  const chosen = pickNewest(candidates);
  const skipped = chosen ? [] : candidates.map((c) => unusableReason(c.path, c.version));
  if (!chosen) passedOver.push(...candidates.map((c) => c.version));
  return { chosen, overrideNote, skipped, passedOver, overrideMissing };
}

/** What would fix "no usable oam", one line per cause that was actually seen. */
function remedyFor({ passedOver, overrideMissing, shim }) {
  const lines = [];
  if (passedOver.some((v) => v !== null)) {
    lines.push(`Run \`oam self-update\` to get oam ${OAM_MIN.join(".")} or newer.\n`);
  }
  if (passedOver.some((v) => v === null)) {
    lines.push("Check that it is an executable oam binary for this platform.\n");
  }
  if (overrideMissing) lines.push("Point OAM_BIN at an existing oam binary, or unset it.\n");
  if (lines.length === 0 && !shim) lines.push("Install oam from https://oamjs.org, or set OAM_BIN=/path/to/oam.\n");
  lines.push("Or use SSH_MCP_RUNTIME=node to run on Node.\n");
  return lines.join("");
}

/** Run the server in THIS process. The zero-overhead fallback. */
async function runInProcess() {
  // A server may gate its bootstrap on being the process ENTRY POINT --
  // `import.meta.url === pathToFileURL(process.argv[1]).href` -- so that its own
  // test file can import the module for unit tests without connecting a stdio
  // transport. aws-mcp does exactly this. Importing the server here would leave
  // argv[1] pointing at THIS launcher, the guard would read false, and the
  // server would load but never serve: the MCP handshake just hangs.
  //
  // Point argv[1] at the server first, so the in-process path is
  // indistinguishable from having executed the file directly. The spawn path
  // needs no equivalent -- there argv[1] is already the server.
  process.argv[1] = SERVER_ENTRY;
  await import(SERVER_URL.href);
}

// ONE reporter for every failed in-process serve -- the Node fallback, the plain
// Node in-process plan, and an oam host at the floor serving itself -- and for a
// launch-failure handler that rejects, so the sync-throw path and the
// 'error'-event path in launchChild cannot drift apart. The message names neither
// "fallback" nor "Node", because an oam host serving itself is neither. runInProcess() is a
// bare import() that rejects when dist/index.js is missing or throws at load,
// and at ESM top level an unhandled rejection is an uncaught exception -- it
// kills the process and replaces this launcher's diagnostic with a raw stack
// trace, which is the exact failure this handling exists to prevent. A failure
// in the server modules (ssh2, the SDK) no longer reaches here: dist/index.js
// loads them with import() inside main() (so --version answers first), and
// main()'s own catch prints "ssh-mcp failed to start" and exits 1.
const fallbackFailed = (e) => {
  process.stderr.write(`ssh-mcp: could not load the server (${e?.message ?? e})\n`);
  process.exitCode = 1;
};

/**
 * A permission flag oam may have put in NODE_OPTIONS: `--permission` (and the
 * older `--experimental-permission`) or any `--allow-*` grant, with or without
 * an `=value`.
 */
const PERMISSION_FLAG = /^--(?:experimental-)?permission$|^--allow-[a-z0-9-]+(?:=.*)?$/;

/**
 * `env` with oam's permission flags removed from NODE_OPTIONS, or `env` itself
 * when there is nothing to remove.
 *
 * oam 0.18.0 appends its own `--permission` / `--allow-*` flags to every child's
 * NODE_OPTIONS "for any program" (oam CHANGELOG 0.18.0, Permissions), so a
 * process started under a sandboxed oam carries them in its environment. Node
 * refuses some of them there -- measured on Node 22:
 * `NODE_OPTIONS="--permission --allow-net" node` exits 9 with "--allow-net is
 * not allowed in NODE_OPTIONS" -- and this launcher has no sandbox to pass on
 * (see NO SANDBOX HERE), so the tokens are dropped before a child is started.
 *
 * Only the INHERITED copy can be removed here. When THIS process was itself
 * started as `oam --permission ...`, oam re-appends those flags from its own
 * execArgv inside spawn(), after this env is built -- measured on oam 0.18.0:
 * the Node child still exits 9 with this env. That host is outside what this
 * launcher supports, since the server needs unrestricted net and child-process
 * grants anyway.
 *
 * Tokens are split on whitespace with double-quoted spans kept whole, which is
 * how Node itself reads NODE_OPTIONS. Pure, so src/tests/launcher.test.ts can
 * extract and test it without booting a runtime.
 */
function stripPermissionFlags(env) {
  const raw = env.NODE_OPTIONS;
  if (!raw) return env;
  const tokens = raw.match(/(?:[^\s"]+|"[^"]*")+/g) ?? [];
  const kept = tokens.filter((t) => !PERMISSION_FLAG.test(t.replaceAll('"', "")));
  if (kept.length === tokens.length) return env;
  const next = { ...env };
  if (kept.length === 0) delete next.NODE_OPTIONS;
  else next.NODE_OPTIONS = kept.join(" ");
  return next;
}

/**
 * The signals a spawned child is shut down by. SIGHUP is here because a host
 * that closes its terminal or ends its session hangs the launcher up; left at
 * the default action it killed this process and orphaned the child, which then
 * lived until stdin EOF (bounded only by EOF_DRAIN_GRACE_MS in src/index.ts).
 *
 * Windows: Node accepts listeners for all three. It raises SIGINT on Ctrl-C and
 * SIGHUP when the console window closes, then Windows terminates the process
 * unconditionally about 10 seconds later. Every process on that console --
 * including an inheriting child -- receives the same close event itself, so,
 * exactly as with Ctrl-C, nothing is forwarded (see signalRelay) and the 2s
 * escalation is the only kill issued; it lands inside Windows' own deadline.
 * With no console (the usual MCP host), none of these ever fires there.
 */
const FORWARDED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];

/**
 * The grace window between forwarding a signal and hard-killing the child. It
 * comfortably exceeds the child's own shutdown budget (server.close ->
 * pool.drain -> killStartedAgent -> ~100ms FIN grace).
 */
const ESCALATE_AFTER_MS = 2000;

/**
 * Forward termination to the child so the server's own shutdown path runs in
 * it rather than the child being orphaned. Pure: every effect is injected, so
 * src/tests/launcher.test.ts extracts and drives it on every platform.
 *
 *   onSignal(sig)  a forwarded signal reached this process
 *   started()      the child's 'spawn' fired: deliver any held signal
 *   failed()       the spawn failed: if a signal was held, exit 128+n and
 *                  return true (the caller must not start a fallback)
 *   settled()      the child is gone: cancel the escalation
 *
 * A signal before 'spawn' is HELD, never dropped and never sent to a child
 * that may not be running yet. Only the first is kept: one signal is all
 * escalation needs (below), and delivering it once 'spawn' fires runs exactly
 * the path an after-spawn signal takes.
 *
 * Registering ANY handler for these suppresses Node's default
 * terminate-on-signal, so the parent's exit has to be arranged explicitly.
 * `child.killed` only records that kill() was CALLED, never that the child is
 * gone, so gating on it swallows every signal after the first and wedges the
 * launcher with no escape hatch.
 *
 * Escalation is driven by a TIMER, not by counting signals, and not by
 * comparing timestamps. Counting is ambiguous: a supervisor routinely sends
 * SIGINT then SIGTERM milliseconds apart, and a terminal Ctrl-C reaches the
 * whole process group, so the child usually gets its own copy alongside ours
 * -- reading "a second signal" as impatience hard-kills a child that is
 * already shutting down cleanly. A timer makes the count irrelevant: ONE press
 * is enough, and a wedged child dies on schedule without the user having to
 * guess how many times to press. It also sidesteps the wall clock --
 * setTimeout is monotonic, so a clock step cannot mis-gate the window in
 * either direction. The exit status is 128+n of the signal that STARTED the
 * timer.
 *
 * POSIX vs Windows, and why `forward` is false on Windows.
 * On POSIX child.kill(sig) delivers a real, catchable signal, so forwarding is
 * what lets the child run its shutdown. On Windows there are no POSIX signals:
 * child.kill IGNORES the name and calls TerminateProcess -- an immediate hard
 * kill (verified: a child with a SIGTERM handler never runs it and dies with
 * code=null). Forwarding there would ABORT the graceful shutdown the console's
 * own Ctrl-C (or close event) just started, skipping the child's
 * process.on("exit") backstop -- which is what reaps an ssh-agent this server
 * spawned (killStartedAgent, src/env.ts) -- and leak the daemon. The console
 * has already notified the child, so on Windows the escalation timer is the
 * only kill issued.
 */
function signalRelay({ forward, kill, exit, signalNumber, setTimer, clearTimer, escalateAfterMs }) {
  let running = false;
  let held = null;
  let escalation = null;
  const deliver = (sig) => {
    if (forward) kill(sig);
    if (escalation) return; // already counting down; further signals are noise
    escalation = setTimer(() => {
      // Still here after its grace window. Stop waiting on it.
      kill("SIGKILL");
      exit(128 + signalNumber(sig));
    }, escalateAfterMs);
  };
  return {
    onSignal(sig) {
      if (running) deliver(sig);
      else held ??= sig;
    },
    started() {
      running = true;
      if (held) deliver(held);
    },
    failed() {
      if (!held) return false;
      exit(128 + signalNumber(held));
      return true;
    },
    settled() {
      if (escalation) clearTimer(escalation);
    },
  };
}

/**
 * Spawn the server in a child runtime and mirror its lifetime.
 *
 * `onLaunchFailed(err)` runs when the child could not be started at all; it is
 * never called once the child is running, which would double-start the server
 * on the same stdio. Every "could not be executed" outcome lands there: the
 * synchronous throw from spawn() and the async 'error' event mean the same
 * thing and must degrade the same way.
 */
async function launchChild(cmd, args, onLaunchFailed) {
  // THIS process being an oam means one below the floor (a supported oam host
  // serves in-process) or any oam under SSH_MCP_RUNTIME=node, and an old oam's
  // `stdio: 'inherit'` does not hand over the fds. Pipe explicitly from every
  // oam host; see ALREADY RUNNING ON OAM.
  const piped = process.versions.oam !== undefined;
  let child = null;

  // Signal handlers go on BEFORE spawn() is called. spawn() is synchronous and
  // the child already exists inside it: on Linux libuv forks, blocks signals
  // only across fork() itself, then waits on the exec-status pipe until the
  // child has exec'd. A SIGINT/SIGTERM/SIGHUP landing there -- or anywhere
  // before a handler exists -- hits Node's default action: the launcher dies
  // and the child is orphaned until stdin EOF. Installed first, such a signal
  // is HELD by the relay (kill() is never called before started(), so `child`
  // may still be null) and delivered the moment 'spawn' fires, or, if the
  // spawn fails instead, ends the launcher with 128+n rather than starting a
  // fallback the host has already asked to stop. See signalRelay.
  const relay = signalRelay({
    forward: !isWin,
    // No try/catch: kill() on an already-exited child returns false, it does
    // not throw. It throws only for a signal the platform does not know, which
    // SIGINT/SIGTERM/SIGHUP/SIGKILL never are (Node maps all four on win32).
    kill: (sig) => child.kill(sig),
    exit: (code) => process.exit(code),
    signalNumber: (sig) => constants.signals[sig] ?? 15,
    setTimer: setTimeout,
    clearTimer: clearTimeout,
    escalateAfterMs: ESCALATE_AFTER_MS,
  });
  const handlers = FORWARDED_SIGNALS.map((sig) => [sig, () => relay.onSignal(sig)]);
  for (const [sig, handler] of handlers) process.on(sig, handler);
  // A failed spawn hands the process to a fallback (in-process serve, or a Node
  // handoff that installs its own relay). Leave it the default signal actions
  // it would have had without this launcher, not a relay with no child.
  const releaseSignals = () => {
    for (const [sig, handler] of handlers) process.off(sig, handler);
  };

  try {
    child = spawn(cmd, args, {
      // inherit keeps the SAME fds, so MCP's newline-delimited JSON framing on
      // stdin/stdout is untouched and the host's stdin-close still reaches the
      // server's shutdown path. Piping preserves both as well: bytes are copied
      // unchanged, and stdin's end propagates to the child.
      stdio: piped ? ["pipe", "pipe", "pipe"] : "inherit",
      // On an oam host, drop the permission flags oam put in NODE_OPTIONS; see
      // stripPermissionFlags. A Node host's env passes through untouched.
      env: process.versions.oam !== undefined ? stripPermissionFlags(process.env) : process.env,
      windowsHide: true,
    });
  } catch (err) {
    // spawn() THROWS for some failures instead of emitting 'error', and the
    // 'error' listener is registered AFTER this call, so it can never observe
    // one -- an uncaught throw here kills the launcher with a raw stack trace
    // instead of falling back.
    //
    // Belt-and-braces, deliberately: an oam reaching this line already answered
    // a version probe, so the shapes that throw synchronously (a .cmd/.bat Node
    // refuses with EINVAL) were diverted by the version gate -- and a Node
    // handoff only ever names node.exe, never a shim. A deleted binary (ENOENT)
    // or a permission failure (EACCES) is routed to the async 'error' event
    // instead. What is left is a genuine TOCTOU: the binary
    // replaced between the probe and the spawn. Cheap to keep, and the
    // alternative is a stack trace in a stdio server.
    //
    // A signal held during spawn() means the host wants this process gone:
    // exit 128+n instead of serving a fallback. Otherwise hand the fallback
    // the default signal actions.
    if (relay.failed()) return;
    releaseSignals();
    await onLaunchFailed(err).catch(fallbackFailed);
    return;
  }

  // If the runtime cannot be executed at all (deleted between the version probe
  // and the spawn, wrong arch, permission), fall back rather than failing the
  // whole server. `spawned` prevents falling back AFTER the child started.
  //
  // Everything that assumes a live child waits for 'spawn'. A failed spawn
  // still emits 'close' (after 'error', with the negative errno as its code), so
  // an unguarded close handler would process.exit() out from under the fallback
  // onLaunchFailed has just started. Piping and signal DELIVERY wait as well,
  // so a child that never ran is never handed the host's stdin or its signals:
  // nothing in this file reads process.stdin before 'spawn'.
  let spawned = false;
  child.on("spawn", () => {
    spawned = true;
    if (piped) {
      process.stdin.pipe(child.stdin);
      child.stdout.pipe(process.stdout);
      child.stderr.pipe(process.stderr);
    }
    relay.started();
  });
  child.on("error", (err) => {
    if (spawned) return;
    // A signal arrived before the spawn failed: the host wants this process
    // gone, so honour it (exit 128+n) instead of serving a fallback.
    if (relay.failed()) return;
    releaseSignals();
    // Handle the rejection instead of discarding the promise: a failing
    // fallback used to escape as an unhandled rejection, replacing this
    // launcher's diagnostic with a raw stack trace.
    onLaunchFailed(err).catch(fallbackFailed);
  });
  // A child that exits before reading everything closes its stdin; the
  // resulting EPIPE is not worth crashing over.
  child.stdin?.on("error", () => {});

  // Piped: wait for 'close', so the child's last stdout bytes are copied out
  // before this process exits. Inherited: 'exit' is enough, the fds were never
  // ours to drain. Either way, only for a child that actually ran -- see the
  // 'spawn' handler above.
  child.on(piped ? "close" : "exit", (code, signal) => {
    if (!spawned) return;
    relay.settled();
    // Mirror the child's fate: a signal death becomes 128+n so callers see a
    // conventional shell exit status rather than a bare 0.
    if (signal) {
      process.exit(128 + (constants.signals[signal] ?? 15));
    }
    process.exit(code ?? 0);
  });
}

/**
 * Hand the server to Node on PATH. Only reachable when THIS process is oam: under
 * SSH_MCP_RUNTIME=node (a supported oam asked for Node, or one below the floor,
 * which never serves), or from fallBackToNode when a below-floor oam host under
 * `auto` found no usable oam to spawn, or the chosen one would not start.
 * `reason`, when given, is noted on stderr.
 */
async function handOffToNode(reason) {
  const node = findNodeOnPath();
  if (!node) {
    // Two ways here, two remedies: an oam below the floor is fixed by updating
    // it, while SSH_MCP_RUNTIME=node on a supported oam asked for Node outright.
    const remedy = reason
      ? `Run \`oam self-update\` to get oam ${OAM_MIN.join(".")} or newer, or launch this command with node.\n`
      : "Put Node on PATH, or unset SSH_MCP_RUNTIME to serve on this oam.\n";
    errSync(
      `ssh-mcp: ${reason || `SSH_MCP_RUNTIME=node on oam ${process.versions.oam}`}, and no Node was found on PATH to run the server instead.\n${remedy}`,
    );
    process.exit(1);
  }
  if (reason) errSync(`ssh-mcp: ${reason}; running on ${node} instead.\n`);
  await launchChild(node, [SERVER_ENTRY, ...process.argv.slice(2)], async (err) => {
    errSync(`ssh-mcp: failed to launch Node at ${node} (${err?.message ?? err})\n`);
    process.exit(1);
  });
}

/**
 * No usable oam, or the chosen one would not start, under a mode that allows
 * Node. `why` finishes the handoff note on an oam host, so a failed spawn --
 * already named on stderr -- is not then reported as nothing being found.
 */
async function fallBackToNode(hostOam, why) {
  if (hostOam === undefined) {
    await runInProcess();
    return;
  }
  await handOffToNode(`this process is oam ${hostOam}, older than ${OAM_MIN.join(".")}, and ${why}`);
}

// Trimmed as well as lowercased: a padded "oam " or "node " read untrimmed would
// fall to `auto` -- for "oam " that silently serves on Node when no usable oam is
// found instead of exiting 1, and for "node " it spawns an oam the caller ruled
// out. Same parse as SSH_MCP_STRICT_HOSTKEYS.
const mode = (process.env.SSH_MCP_RUNTIME ?? "auto").trim().toLowerCase();
const hostOam = process.versions.oam;
const plan = runtimePlan({ mode, hostOam });

/** Choose an oam and spawn it; without one, fall back to Node or exit (oam mode). */
async function discoverAndServe() {
  const { chosen, overrideNote, skipped, passedOver, overrideMissing } = chooseOam();

  if (chosen) {
    if (overrideNote) errSync(`ssh-mcp: ${overrideNote}; using ${chosen.path} (oam ${chosen.version.join(".")}).\n`);
    // `--` separates oam's own flags from the script's argv, so `ssh-mcp
    // --version` and any host-supplied flags survive the hop unchanged.
    await launchChild(chosen.path, ["run", SERVER_ENTRY, "--", ...process.argv.slice(2)], async (err) => {
      if (mode === "oam") {
        errSync(`ssh-mcp: failed to launch oam at ${chosen.path} (${err?.message ?? err})\n`);
        process.exit(1);
      }
      errSync(`ssh-mcp: failed to launch oam at ${chosen.path} (${err?.message ?? err}); using Node instead.\n`);
      await fallBackToNode(hostOam, "the newer oam would not start");
    });
  } else {
    const shim = findOamShim();
    const notes = [
      ...(overrideNote ? [overrideNote] : []),
      ...skipped,
      ...(shim
        ? [
            `found ${shim}, but Node cannot execute a .cmd/.bat directly -- install the native oam binary, or point OAM_BIN at one`,
          ]
        : []),
    ];
    if (mode === "oam") {
      // Explicitly demanded, so this is a real misconfiguration.
      errSync(
        `ssh-mcp: SSH_MCP_RUNTIME=oam but no usable oam (${OAM_MIN.join(".")} or newer) was found.\n` +
          notes.map((note) => `  ${note}\n`).join("") +
          remedyFor({ passedOver, overrideMissing, shim }),
      );
      process.exit(1);
    }
    // auto: falling back is correct, but silence is how someone never learns
    // their OAM_BIN is wrong, their oam is too old to use, or their install is a
    // shape this launcher skips. Only worth saying when something was skipped.
    //
    // errSync, not process.stderr.write: an exit DOES follow, just indirectly.
    // runInProcess() imports dist/index.js, whose top level answers `--version`
    // with console.log + process.exit(0) (src/index.ts) -- and that exit
    // truncates a pending async stderr write on Windows TTYs and pipes.
    if (notes.length > 0) errSync(`ssh-mcp: ${notes.join("; ")}; using Node instead.\n`);
    await fallBackToNode(hostOam, "no newer oam was found").catch(fallbackFailed);
  }
}

if (plan === "in-process") {
  // Guarded like every other in-process fallback: a broken install (missing
  // dist/index.js) must print this launcher's diagnostic, not a raw Node stack
  // trace from the bare import().
  await runInProcess().catch(fallbackFailed);
} else if (plan === "handoff-node") {
  // Only SSH_MCP_RUNTIME=node reaches here: `auto` prefers oam and so plans
  // "discover" (or serves in-process on a supported oam host) instead. Node or
  // nothing -- an oam below the floor says why, a supported one is the caller's
  // explicit choice.
  const belowFloor = !atLeast(parseVersion(hostOam), OAM_MIN);
  await handOffToNode(belowFloor ? `this process is oam ${hostOam}, older than ${OAM_MIN.join(".")}` : "");
} else {
  await discoverAndServe();
}
