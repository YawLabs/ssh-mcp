#!/bin/bash
# =============================================================================
# Release Script -- Test, bump, tag, publish to npm, create GitHub release
# =============================================================================
# Usage:
#   ./release.sh <new-version>    e.g. ./release.sh 0.9.1
#
# Runs from your workstation, which is the ONLY publisher for this repo: it
# bumps, commits, tags, pushes, publishes to npm, creates the GitHub release and
# publishes to the MCP Registry.
# If interrupted, just re-run with the same version -- each step is idempotent.
#
# Prerequisites (all checked in the pre-flight below):
#   - node, npm, gh (authenticated) and jq on PATH
#   - npm automation token in ~/.npmrc (npmjs.com -> Access Tokens -> Generate
#     -> Automation). Do NOT use `npm login --auth-type=web` -- it OVERWRITES
#     that automation token with a 2FA-bound web session, and the next publish
#     then EOTPs on a WebAuthn challenge.
#   - MCP_REGISTRY_TOKEN: a classic GitHub PAT (ghp_) with read:org, owned by a
#     YawLabs org Owner, for the MCP Registry (step 7). Neither gh's gho_ token
#     nor a fine-grained github_pat_ is accepted -- see registry_token_accepted
#   - on main, not behind origin/main, and a clean working tree (a resume may
#     leave only the bump files dirty), so what is published is what the tag
#     points at. A resume after the push (v<version> on origin as the same tag
#     object, naming HEAD) only needs origin/main to contain HEAD, and step 4
#     then pushes nothing -- see assert_main_current
#
# There is no CI publisher: this repo has no .github/workflows and GitHub
# Actions is disabled on it. The fleet copy's CI mode and workstation-to-CI
# handoff were removed, so this script has one linear workstation path.
# =============================================================================

set -euo pipefail
# The failure banner. The ERR trap names the line of a failure at the top
# level; functions do not inherit it, so a failure inside one (a hook refusing
# the step-3 commit, a rejected step-4 push) used to end the run with only the
# tool's own message. The EXIT trap covers that: any non-zero exit nothing has
# reported yet gets a banner. Not `set -E`: bash clears -e inside $(...), so an
# inherited ERR trap printed a false "Release failed" banner INTO the captured
# value whenever a substitution tolerated a failing command, and the run went
# on. fail() and the usage exit set RELEASE_FAIL_REPORTED, having said what is
# wrong already. Both banners go to stderr, never into a captured value.
RELEASE_FAIL_REPORTED=""
trap 'RELEASE_EXIT=$?; RELEASE_FAIL_REPORTED=1; echo -e "\n\033[0;31m  x Release failed at line $LINENO (exit code $RELEASE_EXIT)\033[0m" >&2' ERR
trap 'RELEASE_EXIT=$?; if [ "$RELEASE_EXIT" -ne 0 ] && [ -z "$RELEASE_FAIL_REPORTED" ]; then echo -e "\n\033[0;31m  x Release aborted (exit code $RELEASE_EXIT) -- see the error above\033[0m" >&2; fi' EXIT

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

step() { echo -e "\n${CYAN}=== [$1/$TOTAL_STEPS] $2 ===${NC}"; }
info() { echo -e "${GREEN}  + $1${NC}"; }
warn() { echo -e "${YELLOW}  ! $1${NC}"; }
fail() { echo -e "${RED}  x $1${NC}"; RELEASE_FAIL_REPORTED=1; exit 1; }

# --- CHANGELOG promotion (ported from aws-mcp, originally ctxlint) ----------
# This script had no changelog handling at all: it never promoted the
# [Unreleased] heading, so documented work accumulated there while the
# versions that shipped it went out with no entry (0.14.0 through 0.16.0,
# backfilled on 2026-09-14), and step 6 took the GitHub release notes from
# commit subjects regardless of what CHANGELOG.md said.
#
# Every release now gets a `## [<version>]` entry, and step 6 sources the
# release notes from it:
#   * [Unreleased] has content -> it becomes the version section, and a fresh,
#     empty [Unreleased] heading is left above it for the next change.
#   * [Unreleased] is empty or absent -> a version section is generated from
#     the commit subjects since the previous tag. Raw subjects are less than a
#     hand-written entry, but a version with no entry at all reads as a mistake.
#   * The Keep-a-Changelog link references at the bottom, when the file has
#     them, are moved along: [Unreleased] compares from the new tag, and the
#     version gets its own compare link.

changelog_section() {
  [ -f CHANGELOG.md ] || return 0
  awk -v heading="$1" '
    index($0, "## [" heading "]") == 1 { capture=1; next }
    capture && /^## \[/ { exit }
    capture { print }
  ' CHANGELOG.md
}

# True when a section body carries any non-whitespace content.
changelog_nonempty() { [ -n "$(echo "$1" | tr -d '[:space:]')" ]; }

# Reuse whatever separator this file already puts between version and date.
# The fleet mixes an em-dash and "--"; promoting with a hardcoded one would
# introduce a third style into whichever repos do not use it.
changelog_dash() {
  local d
  d=$(sed -nE 's/^## \[[0-9][^]]*\][[:space:]]+([^[:space:]]+)[[:space:]]+[0-9]{4}-[0-9]{2}-[0-9]{2}.*/\1/p' CHANGELOG.md 2>/dev/null | head -1)
  if [ -n "$d" ]; then printf '%s' "$d"; else printf '%s' '--'; fi
}

# The tag this release is compared against: the newest v* tag reachable from
# HEAD other than this release's own (a re-run after tagging must not compare
# the version with itself). Empty on a first release.
changelog_prev_tag() {
  git describe --tags --abbrev=0 --match 'v*' --exclude "v${VERSION}" 2>/dev/null || true
}

# The body of a generated entry: one bullet per commit subject since the
# previous tag, newest first, with version-bump commits dropped.
changelog_generated_body() {
  local prev=$1 range subjects
  if [ -n "$prev" ]; then range="${prev}..HEAD"; else range="HEAD"; fi
  subjects=$(git log --no-merges --format='%s' "$range" 2>/dev/null \
    | grep -vE '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed 's/^/- /' || true)
  [ -n "$subjects" ] || subjects="- Maintenance release; no changes since ${prev:-the previous release}."
  printf '### Changed\n%s\n' "$subjects"
}

# Keep-a-Changelog link references, when the file uses them: [Unreleased]
# compares from the new tag, and the version gets its own compare link (or a
# tag link on a first release). A version link that already exists is kept.
changelog_update_links() {
  local prev=$1 tmp
  grep -qE '^\[Unreleased\]: .*/compare/.*\.\.\.HEAD' CHANGELOG.md || return 0
  tmp=$(mktemp)
  awk -v ver="$VERSION" -v prev="$prev" -v have_link="$(grep -c "^\[${VERSION}\]: " CHANGELOG.md || true)" '
    !done && /^\[Unreleased\]: .*\/compare\/.*\.\.\.HEAD/ {
      url=$0; sub(/^\[Unreleased\]: /, "", url); sub(/\/compare\/.*$/, "", url)
      print "[Unreleased]: " url "/compare/v" ver "...HEAD"
      if (have_link == 0) {
        if (prev != "") print "[" ver "]: " url "/compare/" prev "...v" ver
        else print "[" ver "]: " url "/releases/tag/v" ver
      }
      done=1; next
    }
    { print }
  ' CHANGELOG.md > "$tmp" || { rm -f "$tmp"; fail "CHANGELOG.md link update failed"; }
  mv "$tmp" CHANGELOG.md
}

# Make sure `## [<version>] <dash> <today>` exists: promote [Unreleased] when it
# has content, otherwise generate the section from the commit subjects.
promote_changelog() {
  [ -f CHANGELOG.md ] || return 0
  local prev
  prev=$(changelog_prev_tag)
  if changelog_nonempty "$(changelog_section "$VERSION")"; then
    info "CHANGELOG.md already has an entry for v${VERSION}"
    changelog_update_links "$prev"
    return 0
  fi
  local today tmp dash heading body
  today=$(date +%F)
  dash=$(changelog_dash)
  heading="## [${VERSION}] ${dash} ${today}"
  tmp=$(mktemp)
  if changelog_nonempty "$(changelog_section "Unreleased")"; then
    # Rewrite only the FIRST [Unreleased] heading: a stray later mention (a link
    # reference, a quoted example) must not become a second, bogus heading.
    # Text goes in through ENVIRON, never awk -v: -v runs escape processing on
    # its value, so a backslash in it would be mangled.
    HEADING="$heading" awk '
      !promoted && index($0, "## [Unreleased]") == 1 { print "## [Unreleased]"; print ""; print ENVIRON["HEADING"]; promoted=1; next }
      { print }
    ' CHANGELOG.md > "$tmp" || { rm -f "$tmp"; fail "CHANGELOG.md promotion failed"; }
    info "CHANGELOG.md: promoted [Unreleased] -> [${VERSION}] ${dash} ${today}"
  else
    body=$(changelog_generated_body "$prev")
    warn "CHANGELOG.md has no [Unreleased] content -- writing [${VERSION}] from the commit subjects since ${prev:-the first commit}; edit it if they undersell the release"
    # Insert below an empty [Unreleased] heading, else above the first version
    # heading, else at the end of the file.
    # ENVIRON, not awk -v: -v runs escape processing on its value, and this
    # repo's subjects name Windows paths -- `\\.\pipe\x` came out as `\.pipex`
    # in CHANGELOG.md and so in the step-6 release notes.
    HEADING="$heading" BODY="$body" awk '
      BEGIN { heading = ENVIRON["HEADING"]; body = ENVIRON["BODY"] }
      !done && index($0, "## [Unreleased]") == 1 { print; print ""; print heading; print ""; print body; done=1; next }
      !done && /^## \[/ { print heading; print ""; print body; print ""; done=1 }
      { print }
      END { if (!done) { print ""; print heading; print ""; print body } }
    ' CHANGELOG.md > "$tmp" || { rm -f "$tmp"; fail "CHANGELOG.md entry generation failed"; }
    info "CHANGELOG.md: added [${VERSION}] ${dash} ${today} from commit subjects"
  fi
  mv "$tmp" CHANGELOG.md
  changelog_update_links "$prev"
}

# Backstop for the promotion above: every release has an entry now, so a
# missing one means promote_changelog did not run or did not land, and the
# release notes in step 6 would silently fall back to commit subjects.
assert_changelog_promoted() {
  [ -f CHANGELOG.md ] || return 0
  changelog_nonempty "$(changelog_section "$VERSION")" && return 0
  fail "CHANGELOG.md has no '## [${VERSION}]' entry -- promote_changelog did not run or did not land."
}

# Release notes for step 6: the version's changelog section, trimmed of the
# blank lines around it; commit subjects only when there is no changelog.
release_notes() {
  local notes
  notes=$(changelog_section "$VERSION" | sed -e '/./,$!d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}')
  if changelog_nonempty "$notes"; then
    printf '%s\n' "$notes"
  elif [ -n "${1:-}" ] && [ "$1" != "v${VERSION}" ]; then
    git log --oneline "${1}..v${VERSION}" --no-decorate | sed 's/^[a-f0-9]* /- /'
  else
    printf 'Initial release\n'
  fi
}

# ---- MCP Registry credential ----------------------------------------------
# registry_token_accepted <token>: true for the only GitHub token kind this
# script lets publish io.github.YawLabs/*: a classic personal access token
# (ghp_). Since 2026-12-06 the registry refuses other kinds at login with a 401
# "This type of token is not accepted" (GHSA-gffq-g4jm-4rph, upstream 37538c7
# "Tighten GitHub token validation") -- including the gho_ OAuth token that
# `gh auth token` returns after a browser `gh auth login`, which step 7 used to
# fall back to, so a release half-shipped: npm and the GitHub release went out,
# then the registry login died. A fine-grained github_pat_ token logs in, but
# cannot be relied on to read org roles, so the publish of an org namespace can
# get a 403. Ported from tailscale-mcp's release.sh, ghp_-only on purpose.
registry_token_accepted() {
  # The whole value, not just the prefix: a bare "ghp_", or a token carrying a
  # trailing CR from a CRLF line in ~/.bash_profile, would pass a ghp_* glob here
  # and fail only at the step-7 login, after npm and the GitHub release shipped.
  # A classic PAT is ghp_ plus base62 -- never an underscore after the prefix
  # (as caddy-mcp and tailscale-mcp check it).
  [[ $1 =~ ^ghp_[A-Za-z0-9]+$ ]]
}

# registry_token_problem <token>: one line saying what is wrong with a token
# registry_token_accepted refuses, and why. Names only the token's PREFIX --
# never prints the token itself.
registry_token_problem() {
  case "$1" in
    "") echo "MCP_REGISTRY_TOKEN is unset or empty." ;;
    gho_*) echo "MCP_REGISTRY_TOKEN is a gho_ OAuth token (what 'gh auth token' returns after a browser login). The MCP Registry has refused OAuth tokens at login since 2026-12-06 (401 \"This type of token is not accepted\")." ;;
    github_pat_*) echo "MCP_REGISTRY_TOKEN is a fine-grained github_pat_ token. It can log in, but cannot reliably read YawLabs org roles, so publishing io.github.YawLabs/* can be refused with a 403." ;;
    ghs_* | ghu_* | ghr_*) echo "MCP_REGISTRY_TOKEN is a ${1%%_*}_ GitHub App token, which the MCP Registry refuses at login." ;;
    ghp_*) echo "MCP_REGISTRY_TOKEN starts with ghp_ but is not a complete classic token (ghp_ followed only by letters and digits): it is empty after the prefix or carries whitespace, an underscore or other characters (often a trailing CR from a CRLF line in ~/.bash_profile)." ;;
    *) echo "MCP_REGISTRY_TOKEN is not a GitHub classic personal access token (no ghp_ prefix)." ;;
  esac
}

# resolve_registry_auth: vet the step-7 credential and set
# MCP_REGISTRY_LOGIN_TOKEN from it, or fail. The ONE resolution of that token:
# the pre-flight calls it so a refused credential stops the run before anything
# is touched, and step 7 calls it again (re-reading MCP_REGISTRY_TOKEN at the
# step boundary) rather than resolving the token a second, different way. There
# is deliberately no `gh auth token` fallback any more: gh's token is a gho_
# OAuth token after a browser login, which the registry refuses.
# MCP_REGISTRY_TOKEN itself is never rewritten.
resolve_registry_auth() {
  MCP_REGISTRY_LOGIN_TOKEN="${MCP_REGISTRY_TOKEN:-}"
  if ! registry_token_accepted "$MCP_REGISTRY_LOGIN_TOKEN"; then
    fail "$(registry_token_problem "$MCP_REGISTRY_LOGIN_TOKEN") Publishing io.github.YawLabs/* to the MCP Registry needs a classic personal access token (ghp_) with the read:org scope, owned by a YawLabs org Owner. Fix: create one at https://github.com/settings/tokens/new?scopes=read:org (Tokens (classic)), then add 'export MCP_REGISTRY_TOKEN=<that token>' to ~/.bash_profile, open a new shell, and re-run. 'gh auth token' is no longer used as a fallback."
  fi
}

# mcp_publisher_reads_token_env <mcp-publisher --version output>: true when
# that mcp-publisher reads the GitHub token from MCP_GITHUB_TOKEN (v1.3.6 and
# later: NewGitHubATProvider in cmd/publisher/auth/github-at.go falls back to
# it when -token is empty; not listed by `login github --help`). An older or
# unreadable version gets the token on argv instead -- without either, `login
# github` starts the interactive device flow.
mcp_publisher_reads_token_env() {
  local v
  v=$(printf '%s\n' "$1" | sed -n 's/.*mcp-publisher \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -1)
  [ -n "$v" ] || return 1
  version_gt "$v" 1.3.5 2>/dev/null
}

# mcp-publisher is PINNED, never "latest": on 2026-12-06 a registry-side
# change reached every repo's release at once through the unpinned
# releases/latest download, with nothing in this repo changing. A pinned
# version is what the registry-error matching in step 7 was checked against,
# and the pinned SHA-256s make the download verifiable: they are embedded
# here, not fetched beside the tarball, so a tampered or swapped release asset
# fails the check instead of being trusted because it came from the same place
# as its checksum. (The release has no GitHub artifact attestations; upstream
# signs the checksums file with cosign, registry_<v>_checksums.txt.sigstore.json.)
# Mirrors tailscale-mcp's release.sh, pinned at 1.8.23 there on 2026-12-08
# (1.8.9's interactive device-flow login hung; 1.8.23's completed). 1.8.23
# reads MCP_GITHUB_TOKEN (cmd/publisher/auth/github-at.go), so
# mcp_publisher_reads_token_env holds for the pinned binary.
#
# To bump: set MCP_PUBLISHER_VERSION, then replace EVERY hash in
# mcp_publisher_pinned_sha256 with the mcp-publisher_<os>_<arch>.tar.gz lines
# of that release's registry_<v>_checksums.txt, e.g.
#   gh release download v<v> --repo modelcontextprotocol/registry \
#     -p 'registry_<v>_checksums.txt' -O - | grep mcp-publisher_
# and update the table in src/tests/release-publisher-pin.test.ts to match.
# A version bumped without its hashes fails closed on every OS/arch.
MCP_PUBLISHER_VERSION=1.8.23

# mcp_publisher_arch <os> <uname -m> <PROCESSOR_ARCHITEW6432> <PROCESSOR_ARCHITECTURE> <PROCESSOR_IDENTIFIER>:
# the release asset arch, amd64 or arm64. On Windows it comes from the
# PROCESSOR_* variables, not uname: Git Bash is an x64 build, so on an ARM64
# machine it runs under emulation and uname -m says x86_64.
mcp_publisher_arch() {
  if [ "$1" = "windows" ]; then
    case "${3:-}|${4:-}|${5:-}" in
      ARM64\|* | *\|ARM64\|* | *\|ARMv8* | *\|ARM64*) echo arm64; return ;;
    esac
  fi
  echo "$2" | sed 's/x86_64/amd64/;s/aarch64/arm64/'
}

# mcp_publisher_pinned_sha256 <os>_<arch>: the pinned tarball SHA-256 for
# MCP_PUBLISHER_VERSION, or status 1 for an OS/arch with none -- the caller
# refuses that rather than installing something unverified.
mcp_publisher_pinned_sha256() {
  case "$1" in
    darwin_amd64)  echo 6f322f40c026617fa52d12fc759a180cb39a1b5faa4f6952d214985cb5dbb734 ;;
    darwin_arm64)  echo 8de65360d7f6334132f71418459eed525932f57f664bfaf1b9923b9df35c3a00 ;;
    linux_amd64)   echo d338561760933e87af6dfce4673b0b9e76d2bb7b954f8d090a9285a77a2d449c ;;
    linux_arm64)   echo e51a5525015dafba9ec38a5a2efc624b9a224c0a5f6263332656b6e7ed53edf8 ;;
    windows_amd64) echo 69addf31645af2fb8f2ca488efb5176237441f4b18e36f4fd55f9520a8980bcc ;;
    windows_arm64) echo fb9ca557dcdcf13936b50f1ad06049c728d26c0682d99ce1ffc186bdcb2bbdd6 ;;
    *) return 1 ;;
  esac
}

# mcp_publisher_sha256 <file>: its SHA-256 in hex. sha256sum (GNU, Git Bash)
# or shasum -a 256 (macOS); status 1 with neither, or on an unreadable file.
mcp_publisher_sha256() {
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out=$(sha256sum "$1") || return 1
  elif command -v shasum >/dev/null 2>&1; then
    out=$(shasum -a 256 "$1") || return 1
  else
    return 1
  fi
  printf '%s\n' "${out%% *}"
}

# mcp_publisher_version_ok <--version output>: true when it names exactly
# MCP_PUBLISHER_VERSION (1.8.23 prints "<date> mcp-publisher 1.8.23 (commit: ...)").
mcp_publisher_version_ok() {
  case "$1" in
    *"mcp-publisher ${MCP_PUBLISHER_VERSION} "* | *"mcp-publisher ${MCP_PUBLISHER_VERSION}") return 0 ;;
  esac
  return 1
}

# mcp_publisher_fetch <url> <out>: one bounded download. --fail so an HTTP
# error fails here instead of saving the error page as a "tarball";
# --connect-timeout and --max-time so a stalled GitHub cannot hang the release
# (the tarballs are ~5 MB). MCP_PUBLISHER_DOWNLOAD_TIMEOUT_S overrides the
# per-attempt limit; with --retry 2 the worst case is about three times that.
mcp_publisher_fetch() {
  curl -fsSL --retry 2 --connect-timeout 20 --max-time "${MCP_PUBLISHER_DOWNLOAD_TIMEOUT_S:-120}" -o "$2" "$1"
}

# mcp_publisher_install <os> <arch> <dest>: make <dest> the verified pinned
# mcp-publisher, or fail. <dest> names the version and os/arch, so a bumped
# pin or a corrected arch downloads the right build instead of reusing an old
# one. Beside it, <dest>.sha256 records the tarball hash it was verified
# against and the binary's own hash. A cached binary is reused only when that
# sidecar names the pinned tarball hash, the binary still hashes the same, AND
# its --version reports MCP_PUBLISHER_VERSION; anything else (no sidecar,
# another version, a hand-replaced file) is replaced by a fresh, verified
# download.
mcp_publisher_install() {
  local os="$1" arch="$2" mp="$3" want got sidecar tmp
  want=$(mcp_publisher_pinned_sha256 "${os}_${arch}") \
    || fail "No pinned mcp-publisher ${MCP_PUBLISHER_VERSION} checksum for ${os}/${arch} -- refusing to install an unverified binary. Set MCP_PUBLISHER to a binary you trust, or pin this platform's hash from the release's checksums file."
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
    || fail "Neither sha256sum nor shasum is on PATH -- cannot verify the mcp-publisher download. Install coreutils (sha256sum) or perl's shasum."
  sidecar="${mp}.sha256"
  if [ -x "$mp" ]; then
    if [ -f "$sidecar" ] \
      && [ "$(sed -n 's/^tarball=//p' "$sidecar")" = "$want" ] \
      && [ "$(sed -n 's/^binary=//p' "$sidecar")" = "$(mcp_publisher_sha256 "$mp" || true)" ] \
      && mcp_publisher_version_ok "$("$mp" --version 2>&1 || true)"; then
      info "mcp-publisher ${MCP_PUBLISHER_VERSION} (${os}/${arch}) cached at $mp, hash-verified"
      return 0
    fi
    warn "cached $mp is not a verified mcp-publisher ${MCP_PUBLISHER_VERSION} -- replacing it with a fresh, verified download"
    rm -f "$mp" "$sidecar"
  fi
  info "mcp-publisher ${MCP_PUBLISHER_VERSION} (${os}/${arch}) not cached at $mp -- downloading"
  mkdir -p "$(dirname "$mp")"
  tmp=$(mktemp -d)
  mcp_publisher_fetch \
    "https://github.com/modelcontextprotocol/registry/releases/download/v${MCP_PUBLISHER_VERSION}/mcp-publisher_${os}_${arch}.tar.gz" \
    "$tmp/mp.tar.gz" \
    || { rm -rf "$tmp"; fail "Failed to download mcp-publisher ${MCP_PUBLISHER_VERSION} (${os}/${arch})"; }
  got=$(mcp_publisher_sha256 "$tmp/mp.tar.gz" || true)
  if [ "$got" != "$want" ]; then
    rm -rf "$tmp"
    fail "mcp-publisher ${MCP_PUBLISHER_VERSION} tarball SHA-256 is ${got:-unreadable}, expected ${want} -- refusing to install it"
  fi
  tar xzf "$tmp/mp.tar.gz" -C "$tmp" || { rm -rf "$tmp"; fail "Failed to extract mcp-publisher tarball"; }
  if [ -f "$tmp/mcp-publisher.exe" ]; then
    mv "$tmp/mcp-publisher.exe" "$mp"
  elif [ -f "$tmp/mcp-publisher" ]; then
    mv "$tmp/mcp-publisher" "$mp"
  else
    rm -rf "$tmp"
    fail "The verified mcp-publisher tarball holds no mcp-publisher binary"
  fi
  rm -rf "$tmp"
  chmod +x "$mp" 2>/dev/null || true
  # Written only after the tarball hash matched, and last, so a run that dies
  # mid-install leaves no sidecar and the next run re-downloads.
  printf 'tarball=%s\nbinary=%s\n' "$want" "$(mcp_publisher_sha256 "$mp")" > "$sidecar"
}

# mcp_registry_login: one bounded `mcp-publisher login github` with the vetted
# MCP_REGISTRY_LOGIN_TOKEN. The token goes in through the environment
# (MCP_GITHUB_TOKEN, scoped to this one command) so it is not on the command
# line, where any local user can read it from the process list. Only a
# mcp-publisher too old to read that variable gets it on argv (-token): its only
# other non-interactive input. Never echoes the token; the login's stdout goes
# to /dev/null at the call sites.
mcp_registry_login() {
  if [ "${MCP_TOKEN_VIA_ENV:-}" = true ]; then
    MCP_GITHUB_TOKEN="$MCP_REGISTRY_LOGIN_TOKEN" mcp_bounded "$MP" login github
  else
    mcp_bounded "$MP" login github -token "$MCP_REGISTRY_LOGIN_TOKEN"
  fi
}

# True when npm itself serves @yawlabs/ssh-mcp@${VERSION}: a 200 from the
# per-version document, the same path the MCP Registry's validator fetches. NOT
# `npm view`: that reads the whole packument, which registry.npmjs.org serves
# from Cloudflare's edge for up to 300 s (Cache-Control: public, max-age=300;
# measured 2026-09-28 still HIT with no-cache request headers), so right after
# a publish it can keep saying the version is absent. The per-version document
# is served uncached (CF-Cache-Status DYNAMIC). The `_` query is belt-and-braces
# against that changing; npm ignores it. Probe-only: any failure reads as "not
# served".
npm_version_live() {
  local code
  if command -v curl >/dev/null 2>&1; then
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 \
      -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
      "https://registry.npmjs.org/@yawlabs%2Fssh-mcp/${VERSION}?_=$(date +%s)${RANDOM}" 2>/dev/null || true)
    [ "$code" = "200" ]
  else
    [ "$(npm view "@yawlabs/ssh-mcp@${VERSION}" version --prefer-online 2>/dev/null || echo "")" = "$VERSION" ]
  fi
}

# version_gt <a> <b>: true when semver <a> is strictly greater than <b>. The
# pre-flight uses it so a FRESH run cannot release a version at or below the
# one in package.json (a typo like 0.2.1 for 0.21.1 used to bump backwards and
# then fail only at npm's E403, after the tag was pushed). Plain numeric
# x.y.z, plus a -prerelease suffix ranked the way semver does (1.0.0-rc.1 <
# 1.0.0), since package.json may carry one even though this script only
# releases plain x.y.z. A +build suffix parses and is ignored, as semver's
# precedence rules say. Exit 0 greater, 1 not greater, 2 unparseable (with the
# offending version on stderr) -- the caller reports 2 as its own failure, so
# a version it cannot read is never described as "not greater", nor a pass.
version_gt() {
  node -e '
    const parse = (v) => {
      const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v);
      return m ? { core: [+m[1], +m[2], +m[3]], pre: m[4] ? m[4].split(".") : [] } : null;
    };
    const a = parse(process.argv[1]), b = parse(process.argv[2]);
    if (!a || !b) {
      console.error("unparseable version: " + (a ? process.argv[2] : process.argv[1]));
      process.exit(2);
    }
    const cmp = (x, y) => {
      for (let i = 0; i < 3; i++) if (x.core[i] !== y.core[i]) return x.core[i] - y.core[i];
      if (!x.pre.length || !y.pre.length) return y.pre.length - x.pre.length;
      for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
        const p = x.pre[i], q = y.pre[i];
        if (p === undefined) return -1;
        if (q === undefined) return 1;
        if (p === q) continue;
        const pn = /^\d+$/.test(p), qn = /^\d+$/.test(q);
        if (pn && qn) return +p - +q;
        if (pn !== qn) return pn ? -1 : 1;
        return p < q ? -1 : 1;
      }
      return 0;
    };
    process.exit(cmp(a, b) > 0 ? 0 : 1);
  ' "$1" "$2"
}

# origin_tag_refs: origin's refs/tags/v${VERSION} line and its ^{} peel line,
# from one ls-remote, shared by every check that asks origin about the tag.
# ls-remote exits 0 with no output for an absent tag, so a non-zero exit is a
# network or auth failure, never "absent". It does not call fail itself: it
# runs inside $(), where fail would end only the subshell, so each caller
# decides how to fail closed. The refs are exact paths, and ref_sha compares
# whole names, so v0.20.10 is never read as v0.20.1.
origin_tag_refs() {
  git ls-remote --tags origin "refs/tags/v${VERSION}" "refs/tags/v${VERSION}^{}"
}

# ref_sha <ls-remote output> <ref>: the SHA printed for exactly <ref>, or empty.
ref_sha() { echo "$1" | awk -v r="$2" '$2 == r {print $1}'; }

# assert_tag_at_head: once v${VERSION} exists locally, it must name HEAD. A tag
# left behind by an earlier, abandoned attempt (or made by hand) used to be
# skipped as "already exists", so the release pushed HEAD to main while npm,
# the GitHub release and the registry described whatever the old tag held.
# Recoveries differ by case. HEAD descending from the tag is a resume whose
# main gained commits after tagging. If the tag never reached origin, nothing
# public names it, so the cheap fix is to drop it and let step 3 re-tag HEAD.
# If origin has it, the version is pinned there, so main must go back to the
# tag -- a bare checkout would not do, since the pre-flight requires main.
# When origin cannot be asked, both are offered with the probe that picks one:
# this is a failure path already, so guessing either way would be the risk.
# Anything else is a tag from an abandoned attempt.
assert_tag_at_head() {
  local tag_commit head refs
  tag_commit=$(git rev-parse -q --verify "refs/tags/v${VERSION}^{commit}" 2>/dev/null) || return 0
  head=$(git rev-parse HEAD)
  [ "$tag_commit" = "$head" ] && return 0
  if git merge-base --is-ancestor "$tag_commit" "$head"; then
    local moved="Tag v${VERSION} points at ${tag_commit}, but HEAD (${head}) has moved past it."
    local retag="delete the tag and re-run, so v${VERSION} is re-tagged at HEAD --
    git tag -d v${VERSION} && ./release.sh ${VERSION}"
    local back="main must be back at the tag. Park the commits after it,
  re-run, then restore them --
    git branch after-v${VERSION} && git reset --keep v${VERSION}
  If origin/main already has them, that is fine: the pre-flight then only
  needs origin/main to contain the tag's commit, and step 4 pushes nothing.
  Or leave v${VERSION} as it is and release the next version instead."
    if ! refs=$(origin_tag_refs 2>/dev/null); then
      fail "${moved}
  git ls-remote could not reach origin to tell whether v${VERSION} was pushed.
  If git ls-remote --tags origin v${VERSION} prints nothing, it was not:
  ${retag}
  If it prints the tag, ${back}"
    fi
    local origin_sha origin_commit local_sha
    origin_sha=$(ref_sha "$refs" "refs/tags/v${VERSION}")
    if [ -z "$origin_sha" ]; then
      fail "${moved}
  v${VERSION} was never pushed to origin, so ${retag}"
    fi
    # Resetting main to the LOCAL tag is only a resume if it is the tag origin
    # has. When they differ, the reset would rebuild a release whose tag step 4
    # then refuses as drift, after lint, build and tests had run again. The tag
    # object is compared as well as the commit it peels to (a lightweight tag
    # has no ^{} line, so its own SHA is the commit): a re-annotated tag at the
    # same commit fails step 4 just the same.
    origin_commit=$(ref_sha "$refs" "refs/tags/v${VERSION}^{}")
    [ -n "$origin_commit" ] || origin_commit="$origin_sha"
    local_sha=$(git rev-parse "refs/tags/v${VERSION}")
    if [ "$origin_commit" != "$tag_commit" ] || [ "$origin_sha" != "$local_sha" ]; then
      fail "${moved}
  The local v${VERSION} (tag ${local_sha}, commit ${tag_commit}) differs from origin's
  (tag ${origin_sha}, commit ${origin_commit}), and origin's is the published one.
  Replace the local tag with origin's and re-run; the check then advises on
  origin's tag --
    git tag -d v${VERSION} && git fetch origin tag v${VERSION}"
    fi
    fail "${moved}
  v${VERSION} is already on origin, so to resume it ${back}"
  fi
  # Not in the history of HEAD: a tag from an abandoned attempt. origin picks the
  # recovery, as above, so only the advice that fits is printed.
  local off="Tag v${VERSION} points at ${tag_commit}, but HEAD is ${head}."
  if ! refs=$(origin_tag_refs 2>/dev/null); then
    fail "${off}
  git ls-remote could not reach origin to tell whether v${VERSION} was pushed.
  If git ls-remote --tags origin v${VERSION} prints nothing, it was not, so
  delete it and re-run: git tag -d v${VERSION}
  If it prints the tag, that version is taken -- release the next one instead."
  fi
  if [ -z "$(ref_sha "$refs" "refs/tags/v${VERSION}")" ]; then
    fail "${off}
  v${VERSION} was never pushed to origin, so delete it and re-run: git tag -d v${VERSION}"
  fi
  fail "${off}
  v${VERSION} is already on origin, so that version is taken -- release the next one instead."
}

# local_tag_exists: the exact ref, never a pattern -- `git tag -l | grep -q
# v0.20.1` also matched v0.20.10, so step 3 skipped creating the real tag.
local_tag_exists() { git rev-parse -q --verify "refs/tags/v${VERSION}" >/dev/null; }

# assert_fresh_tag_absent: on a FRESH run (VERSION above package.json) a local
# v${VERSION} is stale by definition -- the bump commit it should name does not
# exist yet, since every interrupted run past the bump resumes instead. Checked
# in the pre-flight so it fails before the bump, not at step 3 after it.
# Origin is asked too: a v${VERSION} there (pushed from another clone, or the
# local copy deleted) means the version is taken, and the local check alone let
# a fresh run bump, commit and tag before step 4 found the drift. Fails CLOSED
# on an ls-remote error, for the same reason assert_origin_tag_matches does.
# Origin is asked BEFORE the local refusal so that refusal can name the one
# recovery that fits (delete an unpushed tag, or move to the next version)
# instead of handing the user an ls-remote to run and interpret by hand.
assert_fresh_tag_absent() {
  local refs on_origin=""
  if ! refs=$(origin_tag_refs); then
    # Still fail closed, but say a local tag is there too: otherwise fixing the
    # connection only leads to a second refusal, this time over the tag.
    local also=""
    local_tag_exists && also="
  Tag v${VERSION} also exists locally; once origin answers, the re-run says whether to delete it or release the next version."
    fail "git ls-remote origin failed -- cannot check whether v${VERSION} is already taken on origin; fix the connection or auth and re-run${also}"
  fi
  if [ -n "$(ref_sha "$refs" "refs/tags/v${VERSION}")" ]; then on_origin=1; fi
  if local_tag_exists; then
    if [ -n "$on_origin" ]; then
      fail "Tag v${VERSION} already exists locally and on origin, but package.json is still at ${CURRENT_VERSION}, so no run of this script made it -- that version is taken; release the next one instead"
    fi
    fail "Tag v${VERSION} already exists, but package.json is still at ${CURRENT_VERSION}, so no run of this script made it.
  It was never pushed to origin, so delete it and re-run: git tag -d v${VERSION}"
  fi
  if [ -n "$on_origin" ]; then
    fail "Tag v${VERSION} already exists on origin, but package.json is still at ${CURRENT_VERSION} -- that version is taken; release the next one instead"
  fi
}

# assert_origin_tag_matches: the step-4 tag-drift check (see there). Fails
# CLOSED: ls-remote exits 0 with no output for an absent tag, so a non-zero
# exit is a network or auth failure, and reading that as "no tag on origin"
# would skip the very check that keeps the GitHub release off a stale commit.
# The ^{} line is the commit an annotated tag peels to; a lightweight tag has
# none, and its own SHA is the commit.
assert_origin_tag_matches() {
  local refs origin_sha origin_commit local_sha head
  refs=$(origin_tag_refs) \
    || fail "git ls-remote origin failed -- cannot check whether v${VERSION} already exists on origin; fix the connection or auth and re-run"
  origin_sha=$(ref_sha "$refs" "refs/tags/v${VERSION}")
  [ -n "$origin_sha" ] || return 0
  local_sha=$(git rev-parse "v${VERSION}")
  if [ "$origin_sha" != "$local_sha" ]; then
    fail "Tag v${VERSION} exists on origin at $origin_sha but local tag points to $local_sha -- resolve the drift before re-running"
  fi
  # Equal tag objects already imply this via the step-3 check; it is spelled
  # out so origin's copy is held to HEAD directly, not by inference.
  origin_commit=$(ref_sha "$refs" "refs/tags/v${VERSION}^{}")
  [ -n "$origin_commit" ] || origin_commit="$origin_sha"
  head=$(git rev-parse HEAD)
  if [ "$origin_commit" != "$head" ]; then
    fail "Tag v${VERSION} on origin points at $origin_commit, not HEAD ($head) -- that version is already taken on origin; release the next one instead"
  fi
}

# release_tag_pushed_at_head: has this release's push already happened? Exit 0
# when v${VERSION} exists locally, names HEAD, and origin has the SAME tag
# object (so the same commit); 1 when any of that is not so; 2 when origin
# cannot be asked. Never calls fail (callers run it as `... || rc=$?`, where
# set -e does not apply, and each decides how to fail closed on 2). Reads git
# and origin on every call -- never a cached answer. Ported from caddy-mcp
# (37b29d4), built on origin_tag_refs / ref_sha so the exact-ref and ls-remote
# error handling is the one every other tag check uses.
release_tag_pushed_at_head() {
  local local_sha refs origin_sha
  local_sha=$(git rev-parse -q --verify "refs/tags/v${VERSION}" 2>/dev/null) || return 1
  [ "$(git rev-parse "refs/tags/v${VERSION}^{commit}")" = "$(git rev-parse HEAD)" ] || return 1
  refs=$(origin_tag_refs 2>/dev/null) || return 2
  origin_sha=$(ref_sha "$refs" "refs/tags/v${VERSION}")
  [ -n "$origin_sha" ] && [ "$origin_sha" = "$local_sha" ]
}

# assert_main_current <what>: fetch origin/main fresh and hold HEAD to it --
# the pre-flight's check, and step 4's re-read of it. HEAD must contain
# origin/main, or step 4's push is refused as a non-fast-forward only after the
# bump commit and tag exist. The exception is a resume whose push already
# happened (release_tag_pushed_at_head): origin/main moving on past the release
# commit is harmless then, and requiring HEAD to contain it would make the
# resume impossible, since pulling moves HEAD off the tag. That case requires
# the reverse, origin/main containing HEAD (the release commit really landed on
# main) -- or, when only the tag went up, origin/main still behind HEAD, which
# step 4 fast-forwards as before. An ls-remote failure fails CLOSED: it is not
# read as "not pushed". Sets RELEASE_ALREADY_PUSHED to 1 when nothing is left
# to push, empty otherwise (a global, not stdout: fail inside $() would end only
# the subshell, and its message would be captured instead of printed). Every
# refusal goes through fail.
assert_main_current() {
  local what=$1 pushed=0 head_short main_short
  RELEASE_ALREADY_PUSHED=""
  git fetch --quiet origin main || fail "git fetch origin main failed -- cannot check that main is up to date${what}"
  release_tag_pushed_at_head || pushed=$?
  case $pushed in
    0)
      if git merge-base --is-ancestor HEAD origin/main; then
        RELEASE_ALREADY_PUSHED=1
        return 0
      fi
      if ! git merge-base --is-ancestor origin/main HEAD; then
        head_short=$(git rev-parse --short HEAD)
        main_short=$(git rev-parse --short origin/main)
        fail "v${VERSION} is on origin at HEAD (${head_short}), but origin/main (${main_short}) does not contain that commit, and HEAD does not contain origin/main either -- the release commit never landed on main. Resolve that (the tag on origin names ${head_short}) before re-running."
      fi ;;
    2)
      fail "git ls-remote origin failed -- cannot tell whether v${VERSION} (at HEAD) was already pushed; fix the connection or auth and re-run" ;;
    *)
      if ! git merge-base --is-ancestor origin/main HEAD; then
        fail "Local main is behind origin/main -- pull first"
      fi ;;
  esac
}

# assert_release_state <before what>: re-read the release state from disk at a
# step boundary instead of trusting what an earlier step left in variables:
# package.json and server.json (both of its version fields) must carry VERSION,
# and the tag, once it exists, must name HEAD. Run before each step that makes
# the release public (push, npm publish, MCP Registry publish).
assert_release_state() {
  local what=$1 v
  v=$(node -p "require('./package.json').version")
  [ "$v" = "$VERSION" ] || fail "Before $what: package.json is at $v, not $VERSION"
  if [ -f server.json ]; then
    v=$(node -p "require('./server.json').version")
    [ "$v" = "$VERSION" ] || fail "Before $what: server.json .version is $v, not $VERSION"
    v=$(node -p "require('./server.json').packages[0].version")
    [ "$v" = "$VERSION" ] || fail "Before $what: server.json .packages[0].version is $v, not $VERSION"
  fi
  assert_tag_at_head
}

# preflight_repo: the pre-flight's repo checks, run before anything is touched.
# A function (not inline) so the tests can execute it against a temp repo and a
# temp bare origin instead of pattern-matching the script text. Sets the global
# CURRENT_VERSION that the confirmation prompt and step 2 read.
preflight_repo() {
  # DIRTY_TREE (and BUMP_FILES in commit_and_tag) stay upper-case although
  # local: src/release-metadata.test.ts pins the resume-mode exclude list to
  # the step-3 bump files by those names.
  local branch version_cmp DIRTY_TREE
  branch=$(git rev-parse --abbrev-ref HEAD)
  if [ "$branch" != "main" ]; then
    fail "Must be on main (currently on '$branch')"
  fi

  CURRENT_VERSION=$(node -p "require('./package.json').version")

  if [ "$CURRENT_VERSION" = "$VERSION" ]; then
    info "Resuming release v${VERSION}"
    # A resume may already carry its tag; a stale one used to surface only at
    # step 3, after lint, build, tests and the compliance gate had run and
    # step 2 had rewritten server.json and CHANGELOG.md. No-op without a tag.
    assert_tag_at_head
  else
    # package.json equal to VERSION is the resume path above; anything else
    # must move forward, or the bump, commit and tag would all land before npm
    # refused the version.
    version_cmp=0
    version_gt "$VERSION" "$CURRENT_VERSION" || version_cmp=$?
    case $version_cmp in
      0) info "Current version: $CURRENT_VERSION -> $VERSION"
         assert_fresh_tag_absent ;;
      2) fail "Unparseable version: cannot compare $VERSION with package.json's $CURRENT_VERSION (expected x.y.z, optionally with -prerelease and/or +build)" ;;
      *) fail "Version $VERSION is not greater than the current $CURRENT_VERSION in package.json" ;;
    esac
  fi

  # The header's tree prerequisites, enforced. Step 3 stages ONLY the bump
  # files, so uncommitted source changes used to be built, tested and published
  # to npm while the tag pointed at a commit without them. A resume run may
  # leave ONLY the bump files dirty (the run it resumes can die between bumping
  # and committing them); any other change is refused on a resume too, or a
  # resume would publish it exactly the same way. Behind origin/main is refused
  # either way -- the step-4 push would fail, but only after this run had
  # bumped and tagged.
  if [ "$CURRENT_VERSION" = "$VERSION" ]; then
    DIRTY_TREE=$(git status --porcelain -- . ':(exclude)package.json' ':(exclude)package-lock.json' ':(exclude)CHANGELOG.md' ':(exclude)server.json')
  else
    DIRTY_TREE=$(git status --porcelain)
  fi
  if [ -n "$DIRTY_TREE" ]; then
    echo "$DIRTY_TREE"
    fail "Working tree is not clean -- commit or stash the changes above first, so the published package matches the tag"
  fi
  # Behind origin/main is refused, except on a resume whose push already
  # happened (see assert_main_current), which needs only origin/main to
  # contain HEAD.
  assert_main_current ""
  if [ -n "$RELEASE_ALREADY_PUSHED" ]; then
    info "v${VERSION} and its commit are already on origin -- resuming after the push"
  fi
}

# push_release: step 4. --follow-tags pushes only annotated tags reachable
# from the pushed commits, not every local tag, so dangling experimental tags
# lying around are not published.
# Tag-drift safety first: refuse to push if origin already has a tag at this
# name pointing to a different commit (rewound tag elsewhere, parallel release
# race). Without that check `git push --follow-tags` SILENTLY skips updating the
# tag on origin (the tag exists, no fast-forward happens). The main push
# reports success, but origin's tag stays at the old SHA -- and the later
# `gh release create` step then creates a GitHub release linked to that stale
# commit while npm carries the new one.
# Then origin/main is fetched and held to HEAD again -- re-read here, not
# carried over from the pre-flight: a resume whose tag and commit are already
# on origin pushes nothing, since with origin/main moved on past the release
# commit `git push origin main` would be refused as a non-fast-forward.
# A function so the tests can execute it against a temp repo and bare origin.
push_release() {
  assert_origin_tag_matches
  assert_release_state "the push"
  assert_main_current " before the push"
  if [ -n "$RELEASE_ALREADY_PUSHED" ]; then
    info "v${VERSION} and its commit are already on origin -- nothing to push"
    return 0
  fi
  git push origin main --follow-tags
  info "Pushed commit and tag"
}

# commit_and_tag: step 3. The tag check runs BEFORE the bump commit. It used to
# run after: a resume with dirty bump files and a stale v${VERSION} committed
# the bump first and only then refused the tag, leaving a commit behind that
# the recovery advice did not account for. With the tag already at HEAD, dirty
# bump files are refused rather than committed: the commit would move HEAD past
# the tag, which the next assert_release_state rejects -- again after a commit.
# A function so the tests can execute it against a temp repo.
commit_and_tag() {
  # Only files that exist: `git add` refuses a pathspec that matches nothing.
  local BUMP_FILES="package.json"
  [ -f package-lock.json ] && BUMP_FILES="$BUMP_FILES package-lock.json"
  [ -f CHANGELOG.md ] && BUMP_FILES="$BUMP_FILES CHANGELOG.md"
  [ -f server.json ] && BUMP_FILES="$BUMP_FILES server.json"
  local bump_dirty
  # $BUMP_FILES unquoted on purpose: it is a space-separated list of paths.
  # shellcheck disable=SC2086
  bump_dirty=$(git status --porcelain -- $BUMP_FILES 2>/dev/null)

  if local_tag_exists; then
    # Skipped only when it already names this commit; a stale tag fails here.
    assert_tag_at_head
    if [ -n "$bump_dirty" ]; then
      echo "$bump_dirty"
      fail "Tag v${VERSION} already names HEAD, but the bump files above have uncommitted changes -- committing them would move HEAD past the tag. Inspect git diff, then discard them (git checkout -- <file>) or, if they belong in the release, delete the unpushed tag (git tag -d v${VERSION}) and re-run."
    fi
    info "Already committed -- skipping"
    info "Tag v${VERSION} already exists at HEAD -- skipping"
    return 0
  fi

  if [ -n "$bump_dirty" ]; then
    # shellcheck disable=SC2086
    git add -- $BUMP_FILES
    git commit -m "v${VERSION}"
    info "Committed version bump"
  else
    info "Already committed -- skipping"
  fi
  # Annotated (-a) so `git push --follow-tags` below picks it up;
  # lightweight tags are ignored by --follow-tags and would silently
  # fail to publish (release commit lands but tag-push is a no-op).
  git tag -a "v${VERSION}" -m "v${VERSION}"
  info "Tag v${VERSION} created"
}

# SKIP_LINT=1 escape hatch -- wraps `npm` so lint-related runs are no-ops.
#
# THIS SHOULD NOW BE UNNECESSARY, and reaching for it is a signal something
# regressed. `npm run lint` routes through scripts/lint.mjs, which runs biome
# from a binary that works on this host: on Windows ARM64 it provisions the x64
# build of the SAME version package-lock.json installs and runs that under
# emulation.
#
# The earlier text here blamed "the MINGW64-ARM64 npm-run-script wrapper" and
# justified skipping with "CI catches lint regressions anyway". Both were wrong.
# `npm run` is fine on that host (a plain node script through the same wrapper
# exits 0); the SIGSEGV comes from the arm64 biome executable itself
# (`@biomejs/cli-win32-arm64/biome.exe`), reproduced in @yawlabs/aws-mcp by
# invoking that binary directly with no npm in the picture. Nor is it a
# permanent arm64 defect: measured on this host, arm64 biome 2.5.4 exits 139,
# while 2.4.16 and 2.5.13 check a tree and report normally. The wrapper routes
# around the arm64 build regardless of version so that a later bump landing on
# a bad one cannot turn this gate into a crash mid-release.
#
# And there is no CI to fall back on: this repo has no .github/workflows
# directory and GitHub Actions is disabled on it, so nothing downstream
# re-checks formatting -- skipping the lint step means the release is published
# unlinted, full stop.
#
# So: only set SKIP_LINT=1 if scripts/lint.mjs cannot produce a result at all,
# and treat that as a bug to fix rather than a step to routinely skip.
if [ "${SKIP_LINT:-}" = "1" ]; then
  npm() {
    if [ "$1" = "run" ] && [[ "$2" == lint* ]]; then
      warn "SKIP_LINT=1 -- noop 'npm run $2'"
      return 0
    fi
    command npm "$@"
  }
fi

# sync_server_json: step 2. server.json is published to the MCP Registry in
# step 7 and carries the version on the top level AND on every package entry;
# assert_release_state refuses at step 4 unless both match. It runs on every
# run, not only when package.json was bumped, so a resume whose package.json
# was bumped by an earlier invocation still syncs it -- otherwise
# mcp-publisher re-publishes the previous version and gets 400 "cannot
# publish duplicate version". Idempotent: a server.json already in sync on
# every field is not rewritten, so a clean re-run leaves no working-tree dirt.
#
# The skip used to read only the top-level .version, and the rewrite set only
# packages[0]: a stale package version sailed through here and was refused
# at step 4, after the commit and tag. And jq's output goes through tr: the
# native Windows jq writes CRLF, which left a CRLF server.json in the tree and
# a git warning on every bump commit.
sync_server_json() {
  [ -f server.json ] || return 0
  if jq -e --arg v "$VERSION" '.version == $v and all(.packages[]?; .version == $v)' server.json >/dev/null 2>&1; then
    return 0
  fi
  jq --arg v "$VERSION" '.version = $v | if .packages then .packages |= map(.version = $v) else . end' server.json \
    | tr -d '\r' > server.tmp || { rm -f server.tmp; fail "server.json sync failed -- is it valid JSON?"; }
  mv server.tmp server.json
  info "server.json synced to $VERSION"
}

# assert_packed_files: step 5, before the publish. The tarball is the dist/
# step 1 built, linted, tested and graded -- `npm publish --ignore-scripts`
# keeps prepublishOnly from rebuilding it into a second, unchecked build --
# so this checks that build's file list: every bin, exports and main/types
# target in package.json, plus dist/index.js (the CLI the bin launcher runs),
# must be in it. dist/server.js is the package's only exports entry and
# nothing else in the release looks at it.
assert_packed_files() {
  local listing missing
  listing=$(npm pack --dry-run --json --ignore-scripts) \
    || fail "npm pack --dry-run failed -- cannot check what the npm tarball would ship"
  missing=$(printf '%s' "$listing" | node -e '
    const fs = require("fs");
    const packed = new Set(JSON.parse(fs.readFileSync(0, "utf8")).flatMap((p) => p.files.map((f) => f.path.replace(/\\/g, "/"))));
    const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
    const want = new Set(["dist/index.js"]);
    const walk = (v) => {
      if (typeof v === "string") want.add(v.replace(/^\.\//, ""));
      else if (v && typeof v === "object") Object.values(v).forEach(walk);
    };
    [pkg.bin, pkg.exports, pkg.main, pkg.types].forEach(walk);
    console.log([...want].filter((f) => !packed.has(f)).join(" "));
  ') || fail "Could not read the npm pack --dry-run listing"
  [ -z "$missing" ] || fail "The npm tarball would ship without: $missing -- run 'npm run build' and re-run the release"
  info "npm tarball carries every entry point package.json names"
}

TOTAL_STEPS=8

VERSION="${1:-}"

if [ -z "$VERSION" ]; then
  echo "Usage: ./release.sh <version>"
  echo "  e.g. ./release.sh 0.9.1"
  RELEASE_FAIL_REPORTED=1
  exit 1
fi

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fail "Invalid version format: $VERSION (expected X.Y.Z)"
fi

echo -e "${CYAN}Pre-flight checks...${NC}"

command -v node >/dev/null || fail "node not installed"
command -v npm >/dev/null  || fail "npm not installed"
# jq syncs server.json in step 2, AFTER package.json is bumped: without it the
# script died there under set -e, leaving a bumped package.json and an empty
# server.tmp behind. Checked here, before anything is touched.
if [ -f server.json ]; then
  command -v jq >/dev/null || fail "jq not installed (needed to sync server.json's version)"
fi
command -v gh >/dev/null || fail "gh CLI not installed"

# The step-7 MCP Registry credential, vetted HERE, before anything is touched:
# a credential the registry refuses used to surface only at step 7, after npm
# and the GitHub release had shipped. Step 7 vets it again through the same
# function.
if [ -f server.json ]; then
  resolve_registry_auth
  info "MCP Registry: MCP_REGISTRY_TOKEN is a classic PAT (ghp_)"
fi

preflight_repo

if [ "$CURRENT_VERSION" != "$VERSION" ]; then
  echo ""
  echo -e "${YELLOW}About to release v${VERSION}. This will:${NC}"
  echo "  1. Run lint, typecheck, build, tests, the MCP compliance gate and the oam and Yaw MCP floor checks"
  echo "  2. Bump the version in package.json and server.json, and add the CHANGELOG.md entry"
  echo "  3. Commit, tag, and push"
  echo "  4. Publish to npm (the build from step 1)"
  echo "  5. Create the GitHub release"
  echo "  6. Publish to the MCP Registry (needs MCP_REGISTRY_TOKEN)"
  echo "  7. Verify that npm serves the version and the GitHub release exists"
  echo ""
  if [ -t 0 ]; then
    read -p "Continue? (y/N) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
      echo "Aborted."
      exit 0
    fi
  else
    info "Non-interactive shell -- proceeding without confirmation"
  fi
fi

# Step 1: Lint, typecheck, build, test
step 1 "Lint, typecheck, build, test, compliance"

npm run lint || fail "Lint failed (run 'npm run lint:fix')"
npm run typecheck || fail "Type check failed"
npm run build || fail "Build failed"
npm test || fail "Tests failed"

# MCP compliance gate, before anything is tagged. Yaw MCP grades every server it
# fronts with @yawlabs/mcp-compliance and blocks one below its minimum, so a
# regression that drops the grade must stop the release here, not surface for
# users. The grader is a pinned devDependency (same version line Yaw MCP grades
# with) and runs against dist/ over stdio, so it needs no network. Skipped tests
# and grader warnings are printed as warnings; a missing grader is a failure, not
# a skip.
node scripts/check-compliance.mjs || fail "MCP compliance gate failed -- the server must grade A (see above)"

# Is the oam floor current? The drift half already ran inside `npm test`
# (src/tests/oam-floor.test.ts); this adds the network half: is OAM_MIN behind
# the latest oam release? Exits non-zero when it is; SSH_MCP_ALLOW_STALE_OAM=1 is
# the deliberate way past it. No network is not a failure -- the check says so
# and continues.
node scripts/check-oam-floor.mjs || fail "oam floor check failed -- see above. Set SSH_MCP_ALLOW_STALE_OAM=1 to release on the old floor deliberately."

# The Yaw MCP floor: drift (YAW_MCP_MIN vs the README claim and the
# @yawlabs/mcp-compliance devDependency) fails the release, and `npm test`
# already runs that half (src/tests/yaw-mcp-floor.test.ts). A newer
# @yawlabs/mcp on npm is only a WARNING -- nothing at runtime reads this floor
# -- so it prints and the release continues. Offline it says so and passes.
YAW_FLOOR_OUT=$(node scripts/check-yaw-mcp-floor.mjs 2>&1) || { echo "$YAW_FLOOR_OUT"; fail "Yaw MCP floor drift -- see above."; }
echo "$YAW_FLOOR_OUT"
if echo "$YAW_FLOOR_OUT" | grep -q "WARNING"; then
  warn "Yaw MCP floor is behind the latest @yawlabs/mcp -- continuing"
else
  info "Yaw MCP floor has no drift"
fi
info "All checks passed"

# Step 2: Bump version
step 2 "Bump version to $VERSION"

# Re-read the version from disk here, not the value captured at script-start:
# on a resume an earlier run may already have bumped package.json, and the
# skip check below must agree with the file's actual state.
CURRENT_VERSION=$(node -p "require('./package.json').version")

if [ "$CURRENT_VERSION" = "$VERSION" ]; then
  info "Already at v${VERSION} -- skipping"
else
  npm version "$VERSION" --no-git-tag-version
  info "package.json updated"
fi

# UNCONDITIONALLY, not inside the bump else above -- see sync_server_json.
sync_server_json

# Promote the heading BEFORE the bump commit, so the rewrite is committed
# with the version bump rather than left dirty in the working tree.
promote_changelog
assert_changelog_promoted

# Step 3: Commit and tag
step 3 "Commit and tag"

commit_and_tag

# Step 4: Push
step 4 "Push to origin"

# Tag-drift check, release-state re-read, origin/main re-read, then the push --
# or nothing, on a resume whose tag and commit are already on origin. See
# push_release.
push_release

# Step 5: Publish to npm
# The workstation is the only publisher: publish locally, with an EOTP retry
# for fresh WebAuthn sessions.
step 5 "Publish to npm"
assert_release_state "npm publish"
if npm_version_live; then NPM_VERSION="$VERSION"; else NPM_VERSION=""; fi
if [ "$NPM_VERSION" = "$VERSION" ]; then
  info "Already published to npm -- skipping"
else
  # Publish the dist/ step 1 checked, not a rebuild: --ignore-scripts below
  # skips prepublishOnly's `npm run build` (package.json defines no other
  # publish lifecycle script), and this checks that build's file list first.
  assert_packed_files
  # Retry only on EOTP/EAUTH/OTP for fresh WebAuthn sessions; npm's E403
  # "cannot publish over" means the version is already there; fail fast on
  # everything else.
  ATTEMPT=1
  MAX_ATTEMPTS=3
  NPM_ALREADY_THERE=false
  while true; do
    PUBLISH_LOG=$(mktemp)
    if npm publish --access public --ignore-scripts 2>&1 | tee "$PUBLISH_LOG"; then
      rm -f "$PUBLISH_LOG"
      break
    fi
    # npm's own word that the version is already there: the E403 "You
    # cannot publish over the previously published versions". Reachable
    # when the skip check above missed a version npm holds -- its read
    # path lagging the write, or this host unable to read it -- which is
    # the state an immediate re-run after a failed later step starts from.
    # Treated as the skip it should have been, not as a token problem.
    if grep -q 'cannot publish over the previously published versions' "$PUBLISH_LOG"; then
      rm -f "$PUBLISH_LOG"
      NPM_ALREADY_THERE=true
      break
    fi
    if ! grep -qE 'EOTP|EAUTH|one-time password|OTP' "$PUBLISH_LOG"; then
      rm -f "$PUBLISH_LOG"
      fail "npm publish failed (non-OTP error -- see output above).

  If the error was E401 or E404, the automation token in ~/.npmrc is dead.
  npm answers an UNAUTHORIZED PUT with 404, not 401, so 'could not be found
  or you do not have permission' here almost always means 'not authorized'
  -- the package is fine. Confirm which it is:

      npm whoami          # E401 => the token is dead

  Fix: mint a NEW automation token (npmjs.com -> Access Tokens -> Generate
  -> Automation), then write these two lines to ~/.npmrc:

      @yawlabs:registry=https://registry.npmjs.org/
      //registry.npmjs.org/:_authToken=npm_YOURTOKEN

  Do NOT run 'npm login --auth-type=web'. It OVERWRITES the automation token
  with a 2FA-bound web session; the next publish then EOTPs on a WebAuthn
  challenge, and any CI sharing that token starts failing too."
    fi
    rm -f "$PUBLISH_LOG"
    if [ $ATTEMPT -ge $MAX_ATTEMPTS ]; then
      fail "npm publish failed after $MAX_ATTEMPTS OTP-class attempts. WebAuthn session may not be propagating."
    fi
    warn "npm publish attempt $ATTEMPT EOTPed -- waiting 30s for WebAuthn session to propagate"
    ATTEMPT=$((ATTEMPT + 1))
    sleep 30
  done
  if [ "$NPM_ALREADY_THERE" = "true" ]; then
    warn "npm already holds @yawlabs/ssh-mcp@${VERSION} (its E403 said so) though the pre-publish read did not show it -- treating the publish as done"
  else
    info "Published @yawlabs/ssh-mcp@${VERSION} to npm (workstation)"
  fi
fi

# Step 6: Create GitHub release
step 6 "Create GitHub release"

if gh release view "v${VERSION}" >/dev/null 2>&1; then
  info "GitHub release v${VERSION} already exists -- skipping"
else
  PREV_TAG=$(git tag --sort=-v:refname | grep -A1 "^v${VERSION}$" | tail -1)
  NOTES=$(release_notes "$PREV_TAG")

  # --notes-file, not --notes: the body is a whole CHANGELOG section, and
  # passing that as a command-line ARGUMENT exceeds the ~32kB CreateProcess
  # limit on Windows -- `gh: Argument list too long`, exit 126. That killed
  # step 6 of tailscale-mcp's v0.21.0 release AFTER npm had published, and
  # mcp-compliance hit it at 62kB. A file has no such limit anywhere.
  NOTES_FILE=$(mktemp)
  printf '%s\n' "$NOTES" > "$NOTES_FILE"
  # --verify-tag: refuse rather than let gh mint a missing tag at the default
  # branch's tip, which need not be the commit npm published.
  gh release create "v${VERSION}" \
    --verify-tag \
    --title "v${VERSION}" \
    --notes-file "$NOTES_FILE"
  rm -f "$NOTES_FILE"
  info "GitHub release created (notes from CHANGELOG.md [${VERSION}])"
fi

# --- npm propagation gate (part of step 7, deliberately not a step of its own) ---
#
# `npm publish` returns as soon as the registry ACCEPTS the tarball, but the
# version is not immediately readable from the CDN-backed read path. The MCP
# Registry validates by READING the package, so a registry publish that runs
# straight after `npm publish` can fail with "version 'X' was not found
# (status: 404)". ssh-mcp v0.15.3 failed exactly that way, and aws-mcp did on
# three consecutive releases (2.2.0, 2.2.1, 2.2.2). Each recovered only by
# waiting and re-running, i.e. the release cost two invocations and a human
# in the loop.
#
# Polling here makes one invocation enough (ported from aws-mcp's release.sh).
# Three deliberate choices:
#
#   * npm_version_live (curl), not `npm view`. `npm view` reads the whole
#     packument, which Cloudflare's edge caches for up to 5 min, so a poll
#     through it can keep reporting the pre-publish answer well after the
#     version is live -- the loop would then outlast the condition it is waiting
#     on.
#   * The MCP Registry's exact path. Its npm validator requests
#     <base>/url.PathEscape(name)/<version>, and Go's PathEscape turns the scope
#     slash into %2F (`@yawlabs%2Fpkg`, the `@` left bare). A literal-slash URL
#     reaches the same origin but can be a different CDN cache entry, so success
#     there would be a proxy rather than evidence about the path that fails. The
#     helper's `_` cache-buster also changes the full URL. That is harmless
#     while npm serves this document uncached (CF-Cache-Status DYNAMIC). If npm
#     ever caches it, this gate could go green before the registry's own read
#     does, and step 7's retry covers that gap.
#   * WARN, never fail, on timeout. If propagation is genuinely stuck, letting
#     mcp-publisher run produces its own precise error naming the version and
#     status; a timeout message from this loop would replace that with something
#     strictly less informative. This gate can only make the release faster,
#     never worse than it was before it existed.
if [ "${SKIP_NPM_WAIT:-}" = "1" ]; then
  warn "SKIP_NPM_WAIT=1 -- not waiting for npm to serve v${VERSION}"
elif ! command -v curl >/dev/null 2>&1; then
  warn "curl not found -- skipping the npm propagation wait; step 7 may 404 on a fresh publish"
else
  PKG_NAME=$(node -p "require('./package.json').name")
  # 600 s: the @yawlabs/fetch-mcp 0.8.2 release (2026-09-29) spent 295 s of
  # the 300 s this used to be waiting for npm to serve its new version.
  NPM_WAIT_TIMEOUT_S=${NPM_WAIT_TIMEOUT_S:-600}
  NPM_WAITED_S=0
  # 5s: this is a remote read on a minutes-scale wait, so a tighter spin buys
  # nothing. (Under MSYS every `sleep` forks a process -- ~0.1s each -- which is
  # noise at this interval but the reason not to poll sub-second.)
  while [ "$NPM_WAITED_S" -lt "$NPM_WAIT_TIMEOUT_S" ]; do
    if npm_version_live; then
      break
    fi
    sleep 5
    NPM_WAITED_S=$((NPM_WAITED_S + 5))
  done
  if [ "$NPM_WAITED_S" -ge "$NPM_WAIT_TIMEOUT_S" ]; then
    warn "npm still does not serve ${PKG_NAME}@${VERSION} after ${NPM_WAIT_TIMEOUT_S}s -- continuing anyway so the registry step can report the precise error"
  elif [ "$NPM_WAITED_S" -gt 0 ]; then
    info "npm is serving v${VERSION} (waited ${NPM_WAITED_S}s for propagation)"
  else
    info "npm is already serving v${VERSION}"
  fi
fi

# =============================================================================
# Step 7: Publish to the Official MCP Registry
# =============================================================================
# Downstream catalogs (Glama, PulseMCP, mcpservers.org) auto-source from the
# Official MCP Registry; publishing here is what makes the new version visible
# to them. server.json was already bumped in step 2 so the version matches the
# tag.
# mcp_bounded <command...>: run one mcp-publisher call -- a login or a publish
# -- with a time limit, so a registry that never answers cannot hang the
# release. mcp-publisher sends with a bare Go http.Client: Go's default
# transport gives up on a dial after 30 s and on a TLS handshake after 10 s,
# but waits for the answer with no limit at all. The limit here is
# MCP_PUBLISH_TIMEOUT_S seconds (default 90; 0 turns it off), then TERM, then
# KILL MCP_PUBLISH_KILL_AFTER_S seconds later (default 10; at least 1, since
# timeout(1) reads 0 as never), through coreutils timeout(1). --foreground
# keeps mcp-publisher in the terminal's process group, so Ctrl-C still reaches
# it. Git Bash and most glibc distributions ship GNU timeout, Ubuntu 26.04 LTS
# ships uutils' compatible one (its banner also says coreutils), and macOS
# gets it as gtimeout from Homebrew coreutils. BusyBox (Alpine) and Windows'
# own timeout.exe are different programs, which is why the version banner is
# checked. Without a coreutils timeout the call runs unbounded, and a warning
# says so. A call the limit stopped exits 124 -- or 137 when the KILL was
# needed, on newer coreutils such as GNU 9.4 (Git Bash's 8.32 exits 124 even
# then) -- prints a line on stderr saying so, and sets MCP_BOUNDED_STOPPED.
mcp_timeout_setup() {
  MCP_TIMEOUT_READY=1
  MCP_PUBLISH_TIMEOUT_S="${MCP_PUBLISH_TIMEOUT_S:-90}"
  case "$MCP_PUBLISH_TIMEOUT_S" in
    '' | *[!0-9]*)
      warn "MCP_PUBLISH_TIMEOUT_S='${MCP_PUBLISH_TIMEOUT_S}' is not whole seconds -- using 90" >&2
      MCP_PUBLISH_TIMEOUT_S=90
      ;;
  esac
  local kill_after="${MCP_PUBLISH_KILL_AFTER_S:-10}"
  case "$kill_after" in
    '' | *[!0-9]*) kill_after=0 ;;
  esac
  if [ "$kill_after" -eq 0 ]; then
    warn "MCP_PUBLISH_KILL_AFTER_S='${MCP_PUBLISH_KILL_AFTER_S}' is not whole seconds above 0 -- using 10" >&2
    kill_after=10
  fi
  MCP_PUBLISH_KILL_AFTER_S="$kill_after"
  MCP_TIMEOUT_BIN=""
  local t
  for t in timeout gtimeout; do
    command -v "$t" >/dev/null 2>&1 || continue
    case "$("$t" --version 2>/dev/null || true)" in
      *coreutils*)
        MCP_TIMEOUT_BIN="$t"
        break
        ;;
    esac
  done
  if [ -z "$MCP_TIMEOUT_BIN" ]; then
    warn "Neither timeout nor gtimeout on PATH is the coreutils one -- a registry that never answers would hang the MCP Registry step" >&2
  fi
}
mcp_bounded() {
  [ -n "${MCP_TIMEOUT_READY:-}" ] || mcp_timeout_setup
  MCP_BOUNDED_STOPPED=""
  if [ -z "$MCP_TIMEOUT_BIN" ]; then
    "$@"
    return
  fi
  local rc=0
  "$MCP_TIMEOUT_BIN" --foreground -k "$MCP_PUBLISH_KILL_AFTER_S" "$MCP_PUBLISH_TIMEOUT_S" "$@" || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    MCP_BOUNDED_STOPPED=1
    echo "mcp-publisher did not answer within ${MCP_PUBLISH_TIMEOUT_S}s -- stopped it" >&2
  fi
  return "$rc"
}
# mcp_login_fail <message>: fail on a login that did not go through, with
# <message> -- unless the time limit stopped it. That is the registry not
# answering, not a bad credential, and the failure says so instead.
mcp_login_fail() {
  if [ -n "${MCP_BOUNDED_STOPPED:-}" ]; then
    fail "The MCP Registry did not answer the mcp-publisher login within ${MCP_PUBLISH_TIMEOUT_S}s -- npm + GitHub release succeeded, but the MCP Registry step did not. Retry the step (re-run the script) once the registry answers."
  fi
  fail "$1"
}
# The first mcp_bounded call sets the limit up; a value inherited from the
# environment must not stand in for that.
MCP_TIMEOUT_READY=""

step 7 "Publish to MCP Registry"
assert_release_state "the MCP Registry publish"

if [ ! -f server.json ]; then
  info "No server.json -- not an MCP server, skipping registry publish"
else
  # mcp-publisher MCP_PUBLISHER_VERSION, hash-verified and cached at
  # ~/.local/bin (see the pin's comment above mcp_publisher_arch). The OS/arch
  # detection handles Linux, macOS, and Git Bash on Windows (MINGW/MSYS
  # uname -s starts with "mingw" / "msys"). MCP_PUBLISHER overrides the path
  # entirely: the operator's own binary, no download and no hash check, but
  # the version check below still runs and warns.
  OS_RAW=$(uname -s | tr '[:upper:]' '[:lower:]')
  case "$OS_RAW" in mingw*|msys*|cygwin*) OS=windows ;; *) OS="$OS_RAW" ;; esac
  ARCH=$(mcp_publisher_arch "$OS" "$(uname -m)" "${PROCESSOR_ARCHITEW6432:-}" "${PROCESSOR_ARCHITECTURE:-}" "${PROCESSOR_IDENTIFIER:-}")
  if [ -n "${MCP_PUBLISHER:-}" ]; then
    MP="$MCP_PUBLISHER"
    [ -x "$MP" ] || fail "MCP_PUBLISHER=$MP is not an executable file"
  else
    MP="$HOME/.local/bin/mcp-publisher-v${MCP_PUBLISHER_VERSION}-${OS}_${ARCH}"
    mcp_publisher_install "$OS" "$ARCH" "$MP"
  fi
  # Cached or fresh, the binary must run and report the pinned version: a
  # client the registry-error matching below was not checked against fails
  # here, not halfway through a publish.
  MP_VERSION_OUT=$("$MP" --version 2>&1) || fail "mcp-publisher at $MP does not execute (--version failed) -- remove it and retry"
  if ! mcp_publisher_version_ok "$MP_VERSION_OUT"; then
    if [ -n "${MCP_PUBLISHER:-}" ]; then
      warn "MCP_PUBLISHER=$MP reports '${MP_VERSION_OUT}', not the pinned ${MCP_PUBLISHER_VERSION} -- using it as asked"
    else
      fail "mcp-publisher at $MP reports '${MP_VERSION_OUT}', not ${MCP_PUBLISHER_VERSION} -- remove it and retry"
    fi
  fi

  # Log in with a classic GitHub PAT. At login the registry reads the org roles
  # this token can see, and grants io.github.YawLabs/* only to a YawLabs org
  # Owner (read:org lets a classic PAT read them; so do repo, user, write:org
  # and admin:org). It enforces the grant only at publish: a token that cannot
  # read the roles still logs in, and the publish gets a 403.
  #
  # MCP_REGISTRY_TOKEN is vetted again here, at the step boundary, by the same
  # resolve_registry_auth the pre-flight ran: a classic PAT (ghp_) or a stop.
  resolve_registry_auth
  MCP_TOKEN_VIA_ENV=false
  # The pinned binary always passes this; only an MCP_PUBLISHER override can
  # be older than 1.3.6.
  if mcp_publisher_reads_token_env "$MP_VERSION_OUT"; then
    MCP_TOKEN_VIA_ENV=true
  else
    warn "mcp-publisher at $MP is older than 1.3.6 (or its --version is unreadable), so it cannot read MCP_GITHUB_TOKEN -- the token goes on its command line, visible in the process list while the login runs. Unset MCP_PUBLISHER to use the pinned ${MCP_PUBLISHER_VERSION}."
  fi
  mcp_registry_login >/dev/null \
    || mcp_login_fail "mcp-publisher login failed -- its output is above. A 401 there is the registry refusing the token exchange: MCP_REGISTRY_TOKEN is invalid, expired or revoked, though the registry answers 401 when GitHub's own API fails too. A 429, a 5xx or a connection error is the registry or the network. npm + GitHub release succeeded: retry the step (re-run the script) once the cause is fixed."
  # Up to four attempts, 30 s, 60 s, then 90 s apart, and ONLY for the
  # shape waiting cures. The npm gate above reads npm from THIS machine's
  # CDN edge, so it can go green while the MCP Registry's own read still
  # lags (ctxlint v0.27.0 needed the 3rd of 3 retries, ~150 s after the
  # publish). The live registry (v1.8.1; wording from registry PR #1411)
  # answers that lag with "exists, but version '<v>' was not found
  # (status: 404)", and a bad moment on npm's side with "... Likely
  # transient, retry later" (429, 5xx, an inconclusive 404) or "failed to
  # fetch package metadata from NPM" (no status at all). Every other
  # failure -- bad server.json, namespace not owned, auth -- fails the same
  # after any wait, so it stops on the first attempt,
  # the retried cases here and below aside. A duplicate version means an
  # earlier run, or an earlier attempt of this run, already registered it:
  # the state this step wants.
  # The not-found match needs the validator's own "version '<v>'", not the
  # bare version: mcp-publisher from registry main prints "Publishing
  # <name>@<version> to ..." before any error, which would let the
  # package-missing 404 (no version in it) buy the waits.
  # The registry's OWN transient answers are retried on the same clock too:
  # HTTP 429, 502, 503 or 504 on the publish call. Cutting @yawlabs/mcp 1.0.17
  # (2026-09-29) met a 504 from the registry's nginx gateway while its search
  # requests were timing out -- the registry was slow, not saying no. A retry
  # is safe even when the timed-out attempt landed: it then meets the
  # duplicate-version branch below.
  # An attempt that gets no answer at all is retried on the same clock:
  # mcp_bounded (above) stops one the registry never answers, and the client
  # reports a connection that drops before or while answering as "error
  # sending request" or "error reading response". The request may have landed
  # then, so a duplicate on the retry means it did. A connection the client
  # reports as never opened -- a dial, DNS, proxy or certificate error, a TLS
  # handshake that timed out, a proxy that refused the tunnel -- is retried as
  # well, but cannot have landed, and neither can an attempt the registry
  # refused with a 429. A handshake the far end cut off reads like any other
  # drop (EOF, a reset), and is treated as one.
  MCP_PUBLISH_LOG=$(mktemp)
  MCP_DONE=false
  MCP_ATTEMPT=1
  MCP_MAX_ATTEMPTS=4
  MCP_GATEWAY_RETRIED=false
  # Already set up by the first login above; repeated here as a no-op so the
  # checks after the pipeline never depend on that login having run: the
  # attempt below runs in a pipeline's subshell, which cannot set it for them.
  [ -n "${MCP_TIMEOUT_READY:-}" ] || mcp_timeout_setup
  while true; do
    # `|| MCP_PUBLISH_RC=$?` rather than `if`: the exit code is what tells an
    # attempt the limit stopped (124, or 137 where the KILL was needed) from
    # the rest, and under pipefail it is the publisher's, not tee's.
    MCP_PUBLISH_RC=0
    mcp_bounded "$MP" publish 2>&1 | tee "$MCP_PUBLISH_LOG" || MCP_PUBLISH_RC=$?
    if [ "$MCP_PUBLISH_RC" -eq 0 ]; then
      MCP_DONE=true
      break
    fi
    if grep -qiE 'duplicate version|already exists' "$MCP_PUBLISH_LOG"; then
      if [ "$MCP_GATEWAY_RETRIED" = "true" ]; then
        info "MCP Registry refused the retry of ${VERSION} as a duplicate: an attempt of this run that got no clear answer landed"
      else
        info "MCP Registry already has ${VERSION} -- nothing to publish"
      fi
      MCP_DONE=true
      break
    fi
    # The registry's own 429/502/503/504 on the publish call, if that is what
    # this attempt got: empty otherwise. `|| true` because no match is the
    # normal case, and the failing grep would then make the assignment fail,
    # which `set -e` turns into the end of the script.
    MCP_GATEWAY_STATUS=$(grep -oE 'server returned status (429|502|503|504)([^0-9]|$)' "$MCP_PUBLISH_LOG" | head -n 1 | grep -oE '[0-9]{3}' || true)
    # No answer at all, if that is what this attempt got: empty otherwise. A
    # proxy that refuses the tunnel leaves only the rest of its status line
    # right after the quoted URL: a reason phrase that starts with a capital
    # (Go's own errors there start lower case, or are EOF), nothing at all, or
    # "unknown status code" when the line stops at the code. Matching it right
    # after the URL keeps bytes a server echoes back inside Go's own quoted
    # error text from passing for one. A refusal of any other shape reads as a
    # drop, which changes only how a later duplicate is reported.
    MCP_NO_ANSWER=""
    MCP_MAY_HAVE_LANDED=false
    if [ -n "${MCP_TIMEOUT_BIN:-}" ] && { [ "$MCP_PUBLISH_RC" -eq 124 ] || [ "$MCP_PUBLISH_RC" -eq 137 ]; }; then
      MCP_NO_ANSWER="did not answer within ${MCP_PUBLISH_TIMEOUT_S}s"
      MCP_MAY_HAVE_LANDED=true
    elif grep -q 'error sending request' "$MCP_PUBLISH_LOG" \
      && grep -qE 'dial tcp|proxyconnect|tls:|x509:|TLS handshake timeout|error sending request: [A-Z][a-z]+ "[^"]*": ( *|unknown status code|[A-Z]([a-z]|[A-Z]+[ a-z(-]).*)$' "$MCP_PUBLISH_LOG"; then
      MCP_NO_ANSWER="could not be reached"
    elif grep -qE 'error sending request|error reading response' "$MCP_PUBLISH_LOG"; then
      MCP_NO_ANSWER="dropped the connection without an answer"
      MCP_MAY_HAVE_LANDED=true
    fi
    if ! { { grep -qE 'not found \(status: *[0-9]+\)' "$MCP_PUBLISH_LOG" && grep -qF "version '${VERSION}'" "$MCP_PUBLISH_LOG"; } \
        || grep -qE 'Likely transient, retry later|failed to fetch package metadata from NPM' "$MCP_PUBLISH_LOG" \
        || [ -n "$MCP_GATEWAY_STATUS" ] \
        || [ -n "$MCP_NO_ANSWER" ]; }; then
      break
    fi
    if [ "$MCP_ATTEMPT" -ge "$MCP_MAX_ATTEMPTS" ]; then break; fi
    MCP_WAIT=$((MCP_ATTEMPT * 30))
    if [ -n "$MCP_GATEWAY_STATUS" ]; then
      # A 502-504 can come after the attempt landed; a 429 refused it.
      if [ "$MCP_GATEWAY_STATUS" != 429 ]; then MCP_GATEWAY_RETRIED=true; fi
      warn "MCP Registry answered HTTP ${MCP_GATEWAY_STATUS} itself -- busy or timing out, not a verdict -- waiting ${MCP_WAIT}s, then attempt $((MCP_ATTEMPT + 1)) of ${MCP_MAX_ATTEMPTS}"
    elif [ -n "$MCP_NO_ANSWER" ]; then
      if [ "$MCP_MAY_HAVE_LANDED" = true ]; then MCP_GATEWAY_RETRIED=true; fi
      warn "MCP Registry ${MCP_NO_ANSWER} -- waiting ${MCP_WAIT}s, then attempt $((MCP_ATTEMPT + 1)) of ${MCP_MAX_ATTEMPTS}"
    else
      warn "MCP Registry cannot see @yawlabs/ssh-mcp@${VERSION} on npm yet -- waiting ${MCP_WAIT}s, then attempt $((MCP_ATTEMPT + 1)) of ${MCP_MAX_ATTEMPTS}"
    fi
    sleep "$MCP_WAIT"
    # A fresh registry token before every retry: tokens last 5 minutes, and an
    # attempt that meets a timing-out gateway spends the gateway's own timeout
    # before its 504 arrives, so the waits plus four slow attempts can outlast
    # the token the login above issued -- and an expired token is a 401 that
    # fails the step.
    mcp_registry_login >/dev/null \
      || warn "mcp-publisher login refresh failed -- the next attempt may be refused as unauthorized"
    MCP_ATTEMPT=$((MCP_ATTEMPT + 1))
  done
  # The registry decides the namespace grant at login, from the org roles the
  # token can read, but enforces it only at publish: a token that cannot read
  # YawLabs org roles, or whose owner is not a YawLabs org Owner, logs in fine
  # and is refused here with a 403.
  MCP_REFUSED_NAMESPACE=false
  if grep -q 'server returned status 403' "$MCP_PUBLISH_LOG"; then MCP_REFUSED_NAMESPACE=true; fi
  rm -f "$MCP_PUBLISH_LOG"
  if [ "$MCP_DONE" = "true" ]; then
    info "Published to MCP Registry"
  else
    if [ "$MCP_REFUSED_NAMESPACE" = true ]; then
      warn "A 403 on publish is the registry refusing the io.github.YawLabs namespace. It grants that namespace only to a YawLabs org Owner whose token can read org roles: a classic PAT (ghp_) with the read:org scope (repo, user, write:org or admin:org also work). The membership does not have to be public, whatever the registry's own message says."
    fi
    fail "mcp-publisher publish failed -- npm + GitHub release succeeded, but the MCP Registry did not. Retry the step (re-run the script) once the cause is identified."
  fi
fi

# Step 8: Verify
step 8 "Verify"

# Poll up to 120 times 5s apart (about 600s of sleeps, plus each read) rather
# than read once after 3s: the @yawlabs/fetch-mcp 0.8.2 release (2026-09-29)
# spent 295 s of its 300 s gate waiting for npm to serve its new version, and
# the npm gate before the MCP Registry step only warns when it runs out.
LIVE_VERSION=""
for i in $(seq 1 120); do
  if npm_version_live; then LIVE_VERSION="$VERSION"; break; fi
  if [ "$i" -lt 120 ]; then sleep 5; fi
done
if [ "$LIVE_VERSION" = "$VERSION" ]; then
  info "npm: @yawlabs/ssh-mcp@${LIVE_VERSION}"
else
  warn "npm: @yawlabs/ssh-mcp@${VERSION} not served yet after the wait above -- may still be propagating"
fi

GH_TAG=$(gh release view "v${VERSION}" --json tagName --jq '.tagName' 2>/dev/null || echo "")
if [ "$GH_TAG" = "v${VERSION}" ]; then
  info "GitHub release: ${GH_TAG}"
else
  warn "GitHub release: not found"
fi

echo ""
echo -e "${GREEN}v${VERSION} released successfully!${NC}"
echo -e "${GREEN}  install: npm i @yawlabs/ssh-mcp@${VERSION}${NC}"
echo ""
