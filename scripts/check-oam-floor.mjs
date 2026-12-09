#!/usr/bin/env node
/**
 * Is the oam floor current, and does the whole repo agree on what it is?
 *
 * The policy is that this server is verified on ONE oam release at a time, and
 * `OAM_MIN` in bin/ssh-mcp.mjs is what enforces it: the launcher refuses to serve
 * on anything older. Two things go wrong with that by hand, and both have.
 *
 * Ported from aws-mcp (scripts/check-oam-floor.mjs there), where both failures
 * below actually happened; only the file names, the floor-pin shape (vitest's
 * `expect(floor).toEqual([x, y, z])`) and the opt-out variable differ.
 *
 * DRIFT. The floor is quoted in prose and in test fixtures as well as in the
 * constant -- README's Runtime selection section, the launcher's own comments and
 * the floor pin in src/tests/launcher.test.ts. A bump that misses one leaves the
 * docs describing a floor the code does not have. In aws-mcp a source file once
 * sat at 0.9.0 while the constant said 0.15.2. This half needs no network and is
 * checked on every `npm test` through src/tests/oam-floor.test.ts, which is what
 * makes it gate a release (release.sh runs the suite) without anyone remembering
 * to run anything.
 *
 * STALENESS. oam keeps shipping. In aws-mcp, 0.16.3 was published two hours
 * before the release that pinned it -- so "latest" moves faster than a release
 * cycle, and the floor is stale again the moment upstream publishes. This half needs the network,
 * so it lives here and runs from release.sh rather than from the unit suite.
 *
 * Usage:
 *   node scripts/check-oam-floor.mjs              both checks
 *   node scripts/check-oam-floor.mjs --offline    drift only, no network
 *   node scripts/check-oam-floor.mjs --root DIR   check that tree (for tests)
 *
 * Exit 1 on drift, always -- an inconsistent repo is a bug with no upside.
 * Exit 1 when the floor is behind the latest release, UNLESS
 * SSH_MCP_ALLOW_STALE_OAM=1, which is the deliberate, visible way to ship a
 * release anyway. Exit 0 when the network is unavailable: a checker that turns an
 * offline machine into a failed release would just get switched off.
 */

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isMainModule } from "./is-main-module.mjs";

const args = process.argv.slice(2);
const OFFLINE = args.includes("--offline");
const rootFlag = args.indexOf("--root");
const REPO_ROOT =
  rootFlag !== -1 && args[rootFlag + 1]
    ? resolve(args[rootFlag + 1])
    : resolve(dirname(fileURLToPath(import.meta.url)), "..");

const OAM_RELEASES_API = "https://api.github.com/repos/YawLabs/oam/releases/latest";
const FETCH_TIMEOUT_MS = 10_000;

/**
 * Files that quote the floor, with the sentence-level rules applied below.
 * CLAUDE.md states the floor too ("OAM_MIN (the latest oam release, X.Y.Z)") and
 * was once left a release behind while every gate passed. CHANGELOG.md is read
 * only in its [Unreleased] section: every released entry describes the floor of
 * ITS release, which is the point of a changelog.
 */
const SCANNED = ["bin/ssh-mcp.mjs", "README.md", "src/tests/launcher.test.ts", "CLAUDE.md", "CHANGELOG.md"];

/** The part of a file that is scanned: all of it, except CHANGELOG's released entries. */
function scannedLines(rel, text) {
  const lines = text.split("\n");
  if (rel !== "CHANGELOG.md") return lines.map((raw, i) => ({ raw, no: i + 1 }));
  const start = lines.findIndex((l) => /^## \[Unreleased\]/i.test(l));
  if (start === -1) return [];
  const out = [];
  for (let i = start + 1; i < lines.length && !/^## \[/.test(lines[i]); i++) out.push({ raw: lines[i], no: i + 1 });
  return out;
}

/**
 * A line split into sentences, the unit FLOOR_CLAIM and ABOUT_OAM are decided
 * over. README and CLAUDE.md paragraphs are ONE physical line each, so a
 * line-level HISTORICAL exemption skipped a whole paragraph -- the current floor
 * claim along with the history clause beside it ("serves only on oam X or newer
 * ... used to be broken on oam 0.20.2"), and a stale floor there passed. A split
 * needs whitespace after the punctuation, so the dots inside a version or a file
 * name never split.
 */
function sentences(line) {
  return line.split(/(?<=[.!?])\s+/);
}

/**
 * A sentence split further into clauses, at `;` and at a dash set off by spaces
 * (` -- `, or an em-dash): the unit HISTORICAL is applied to, so it exempts a
 * history clause ("-- the gap that used to earn one is closed") and not the claim
 * beside it. Only HISTORICAL: whether the sentence is a floor claim about oam at
 * all is decided over the whole sentence, because real claims put the floor word,
 * "oam" and the version in different clauses -- "The latest oam release, X.Y.Z --
 * bump OAM_MIN ...", "...; and uses the newest one at X.Y.Z or newer", "older
 * than X.Y.Z, not runnable, or a shim" between em-dashes. Deciding that per clause
 * left all three unchecked.
 */
function clauses(sentence) {
  return sentence.split(/(?<=;)\s+|\s+(?:--|\u2014)\s+/);
}

/**
 * A sentence is making a claim ABOUT the floor when it carries one of these. Chosen
 * from how the floor is actually phrased in this repo rather than invented
 * (X.Y.Z standing for the floor): "X.Y.Z or newer", "older than X.Y.Z",
 * "oam X.Y.Z is the minimum", "The minimum is the latest oam release, currently
 * X.Y.Z", "the current X.Y.Z floor", README's Requirements bullet "oam X.Y.Z+",
 * and the constant itself.
 */
const FLOOR_CLAIM = /or newer|older than|\bminimum\b|floor|OAM_MIN|\d\+(?![\d.])/i;

/**
 * ...and it has to be about OAM. In aws-mcp, where this was written, the scan
 * otherwise flagged AWS CLI versions ("CLI 2.35.3 or newer") -- five false
 * positives on the first run, which is how a checker gets switched off. Here the
 * same rule keeps OpenSSH and Node versions out of it.
 */
const ABOUT_OAM = /\boam\b|OAM_MIN|OAM_BIN/i;

/**
 * ...unless the line is talking about the PAST, in which case an old version on
 * it is the point. Every one of these is a real sentence in the repo: the startup
 * numbers "taken with oam 0.8.2, long before the current floor", the sandbox note
 * "re-measured against oam X.Y.Z", and the launcher comment about a bug where it
 * "bound to 0.9.0" despite a newer oam being on PATH; and the README's "while
 * oam 0.20.2 was the floor". Applied to one clause at a time (see `clauses`),
 * so it exempts the history clause and not the sentence around it.
 */
const HISTORICAL = /taken with|re-measured|long before|used to|bound to|before 0\.9\.0|was the floor/i;

/**
 * A previous floor quoted beside the new one, the changelog's "is now X.Y.Z (was
 * W.V.U)". Only that one token is set aside, like HOST_VERSION below; the rest of
 * the sentence is still checked.
 */
const PREVIOUS_VERSION = /\bwas (?:oam )?\d+\.\d+\.\d+/gi;

const VERSION_RE = /(\d+)\.(\d+)\.(\d+)/g;

/**
 * The one version a floor claim may carry that is not the floor: the host's, in
 * the launcher's diagnostic "this process is oam <host>, older than <floor>".
 */
const HOST_VERSION = /\bis oam \d+\.\d+\.\d+, older than/g;

/**
 * A floor the TESTS invent, never the real one: src/tests/launcher.test.ts raises
 * OAM_MIN to [99, 0, 0] (makeLayout({ oamMin })) so that the Node running the suite
 * reads as "too old", and then asserts "older than 99.0.0". That is a fixture, not a
 * stale claim, so it is set aside like the host version above.
 */
const SYNTHETIC_FLOOR = /\b99\.0\.0\b/g;

export function parseVersion(text) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(text.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

export function compareVersions(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/** The source of truth: `const OAM_MIN = [x, y, z];` in the launcher. */
export function readFloor(root) {
  const text = readFileSync(join(root, "bin/ssh-mcp.mjs"), "utf8");
  const m = /const OAM_MIN = \[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]/.exec(text);
  if (!m) throw new Error("could not find `const OAM_MIN = [x, y, z]` in bin/ssh-mcp.mjs");
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/**
 * Every floor claim in the repo that names a version other than the floor.
 * FLOOR_CLAIM and ABOUT_OAM are decided per sentence and HISTORICAL per clause,
 * never per line; see `sentences` and `clauses`.
 *
 * Backslashes are stripped before matching because launcher.test.ts states the
 * floor inside a regex literal (`older than X\.Y\.Z`), and that is a floor claim
 * like any other -- it is asserting the launcher's own diagnostic.
 */
export function findDrift(root, floor) {
  const want = floor.join(".");
  const problems = [];
  for (const rel of SCANNED) {
    let text;
    try {
      text = readFileSync(join(root, rel), "utf8");
    } catch {
      continue; // a tree without this file is not this check's business
    }
    for (const { raw, no } of scannedLines(rel, text)) {
      for (const sentence of sentences(raw)) {
        if (!FLOOR_CLAIM.test(sentence) || !ABOUT_OAM.test(sentence)) continue;
        for (const clause of clauses(sentence)) {
          if (!HISTORICAL.test(clause)) checkClaim(clause, raw, no, rel, want, problems);
        }
      }
    }
  }
  return problems;
}

/** Record every version in one clause of a floor-claim sentence that is not the floor. */
function checkClaim(clause, raw, no, rel, want, problems) {
  // A HOST version beside the floor is not a floor claim: "this process is oam
  // 0.9.0, older than X.Y.Z" names the oam that was found AND the floor, and
  // both belong there. Only that one token is set aside. This used to skip any
  // line that named the floor, which passed a table row holding "X.Y.Z or
  // newer" beside a stale "older than <old floor>" -- the README's env-var
  // rows, after the 0.17.0 bump.
  const claims = clause
    .replaceAll("\\", "")
    .replace(HOST_VERSION, "is oam <host>, older than")
    .replace(SYNTHETIC_FLOOR, "<synthetic floor>")
    .replace(PREVIOUS_VERSION, "was <previous floor>");
  for (const m of claims.matchAll(VERSION_RE)) {
    if (m[0] !== want) problems.push({ file: rel, line: no, found: m[0], text: raw.trim().slice(0, 110) });
  }
}

/**
 * The launcher's floor and the test that pins it, compared as arrays rather than
 * as text. This is the one pair that must match exactly, and the assertion in
 * launcher.test.ts is deliberately a floor-pin, so a bump that misses it means the
 * suite is asserting the old floor.
 */
export function findFloorAssertionMismatch(root, floor) {
  let text;
  try {
    text = readFileSync(join(root, "src/tests/launcher.test.ts"), "utf8");
  } catch {
    return null;
  }
  const m = /expect\(floor\)\.toEqual\(\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]\)/.exec(text);
  if (!m) return "src/tests/launcher.test.ts no longer pins the floor with expect(floor).toEqual([x, y, z])";
  const pinned = [Number(m[1]), Number(m[2]), Number(m[3])];
  return compareVersions(pinned, floor) === 0
    ? null
    : `src/tests/launcher.test.ts pins the floor at ${pinned.join(".")}, but OAM_MIN is ${floor.join(".")}`;
}

async function fetchLatestOam() {
  const signal = AbortSignal.timeout(FETCH_TIMEOUT_MS);
  const headers = { accept: "application/vnd.github+json", "user-agent": "ssh-mcp-floor-check" };
  // A token is not required for a public release read, but use one when the
  // environment already has it: unauthenticated GitHub API calls are rate-limited
  // per IP, and a release script is exactly when that bites.
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(OAM_RELEASES_API, { headers, signal });
  if (!res.ok) throw new Error(`GitHub API answered ${res.status}`);
  const body = await res.json();
  const version = parseVersion(String(body.tag_name ?? ""));
  if (!version) throw new Error(`could not read a version from tag_name=${JSON.stringify(body.tag_name)}`);
  return { version, tag: body.tag_name };
}

async function main() {
  const floor = readFloor(REPO_ROOT);
  console.log(`oam floor (OAM_MIN in bin/ssh-mcp.mjs): ${floor.join(".")}`);

  let failed = false;

  const mismatch = findFloorAssertionMismatch(REPO_ROOT, floor);
  if (mismatch) {
    console.error(`DRIFT: ${mismatch}`);
    failed = true;
  }

  const drift = findDrift(REPO_ROOT, floor);
  if (drift.length > 0) {
    console.error(`DRIFT: ${drift.length} floor claim(s) name a version other than ${floor.join(".")}:`);
    for (const d of drift) console.error(`  ${d.file}:${d.line}  says ${d.found}  |  ${d.text}`);
    console.error("Update them, or reword the line if it is describing the past (see HISTORICAL in this script).");
    failed = true;
  } else if (!mismatch) {
    console.log(`  no drift: every floor claim in ${SCANNED.join(", ")} agrees`);
  }

  if (!OFFLINE) {
    try {
      const latest = await fetchLatestOam();
      const cmp = compareVersions(floor, latest.version);
      if (cmp < 0) {
        console.error(`STALE: oam ${latest.tag} is published and the floor is ${floor.join(".")}.`);
        console.error("  The policy is one verified release at a time, so bump OAM_MIN, re-verify on it");
        console.error("  (full MCP handshake on the new oam), and update the docs and fixtures.");
        if (process.env.SSH_MCP_ALLOW_STALE_OAM === "1") {
          console.error("  SSH_MCP_ALLOW_STALE_OAM=1 is set -- continuing anyway.");
        } else {
          console.error("  Set SSH_MCP_ALLOW_STALE_OAM=1 to release on the old floor deliberately.");
          failed = true;
        }
      } else if (cmp > 0) {
        // Not an error: a floor ahead of the latest published release is what a
        // pre-release or a locally built oam looks like, and the launcher's own
        // behaviour (serve at or above the floor) is unaffected.
        console.log(`  floor is AHEAD of the latest published release (${latest.tag}) -- prerelease or local build`);
      } else {
        console.log(`  current: matches the latest oam release (${latest.tag})`);
      }
    } catch (err) {
      // Deliberately not a failure. See the header.
      console.log(`  staleness not checked: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  process.exit(failed ? 1 : 0);
}

// Only run when invoked directly, so the helpers above stay importable.
if (isMainModule(process.argv[1], import.meta.url)) {
  await main();
}
