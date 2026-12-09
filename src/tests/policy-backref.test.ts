import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { enforcePolicy } from "../policy.js";

// A blacklist splits an ambiguous brace span (each half is a deny of its own) EXCEPT where the split
// cuts across a backreference: a `\N` / `\k<name>` whose group lands in a different entry, or whose
// number points at a different group once the entry is renumbered. These pin exactly that rule.
describe("command policy: backreferences across a brace-span split", () => {
  beforeEach(() => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX", "");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  // Read whole, `(a)\{$,^b\}|\1` is a dead first branch plus `\1` -- a reference to a group that did
  // not participate, which matches the empty string -- so it denies EVERY command. Split at `$,^`,
  // `^b\}|\1` has no group 1 (`\1` is the octal escape \x01), and `ls` got through.
  it.each([
    ["anchored comma, reference after the closer", String.raw`(a)\{$,^b\}|\1`],
    ["anchored comma, closer beyond a second comma", String.raw`(a)\{$,^b,c\}|\1`],
    ["anchored comma, named reference", String.raw`(?<n>a)\{$,^b\}|\k<n>`],
    ["alternation before the anchored comma", String.raw`(a)\{a|$,^b\}|\1`],
    ["anchored comma, no closer", String.raw`(a)\{$,^b|\1`],
  ])("a blacklist that a split would cut across a backreference fails closed: %s", (_name, value) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_BLACKLIST/);
    expect(() => enforcePolicy("ls")).toThrow(/backreference/);
  });

  it.each([
    ["reference inside the braces, group before them", String.raw`(x)\{1,\1\}`],
    ["forward reference renumbered into an octal escape", String.raw`(x)\{\2,(y)\}`],
    ["second of two groups", String.raw`(a)(b)\{1,\2\}`],
    ["named group in the other piece", String.raw`(?<n>x)\{1,\k<n>\}`],
  ])("a backreference whose group lands in another piece fails closed: %s", (_name, value) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).toThrow(/backreference/);
  });

  // Two brace spans chained by the comma inside each: read whole, `\1` names a group that did not
  // participate (matches the empty string, so every command is denied); split, the last piece
  // `4\}|\1` has no group and `\1` is the octal escape \x01. The check must see the chain as ONE
  // region -- checked span by span, span 2's region began after span 1's comma and missed `(a)`.
  it.each([
    ["chained spans, reference after the second", String.raw`(a)\{1,2\}x\{3,4\}|\1`],
    ["chained spans, second group referenced", String.raw`(a)\{1,2\}(b)\{3,4\}|\2`],
    ["chained open-ended spans", String.raw`(a)\{1,\}\{,2\}|\1`],
    ["anchored-comma span chained to a second span", String.raw`(a)\{$,^b\}x\{3,4\}|\1`],
    ["three chained spans", String.raw`(a)\{1,2\}x\{3,4\}y\{5,6\}|\1`],
  ])("a backreference across chained brace spans fails closed: %s", (_name, value) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_BLACKLIST/);
    expect(() => enforcePolicy("ls")).toThrow(/backreference/);
  });

  // Group numbering must count EVERY capture group the engine counts. JS accepts a named group whose
  // name is spelled with an escape (backslash-u0061 for `a`) or holds non-ASCII text
  // (`(?<e-acute>x)`); a scan that missed those counted no group, so every `\N` after them shifted
  // and `\k<...>` never resolved, and each of these blacklists (whole: matches every command) was
  // split into pieces that let `ls` through. Anything the scan cannot resolve for certain -- an
  // escaped or non-ASCII name on a group or a `\k<>`, a `\k` with no `<name>` or a `\k<>` that names
  // no group while the region has named groups, a name used twice (ES2025 duplicate named groups) --
  // fails closed.
  const eAcute = String.fromCharCode(0xe9);
  // The six-character escape backslash-u0061 (spelling `a`), built at runtime so no source
  // normalization can turn it into a plain `a`.
  const escA = `${String.fromCharCode(92)}u0061`;
  it.each([
    ["escaped group name, numbered reference", `(?<${escA}>x)${String.raw`\{1,2\}|\1`}`],
    ["non-ASCII group name, numbered reference", `(?<${eAcute}>x)${String.raw`\{1,2\}|\1`}`],
    ["escaped group name, named reference", `(?<${escA}>x)${String.raw`\{1,2\}|\k<a>`}`],
    ["escaped group name, anchored comma", `(?<${escA}>a)${String.raw`\{$,^b\}|\1`}`],
    ["escaped name in the reference", `${String.raw`(?<a>x)\{1,2\}|\k<`}${escA}>`],
    ["non-ASCII name on group and reference", `(?<${eAcute}>x)${String.raw`\{1,2\}|\k<`}${eAcute}>`],
    ["reference naming no group while named groups exist", String.raw`(?<a>x)\{1,2\}|\k<b>`],
    ["\\k with no <name>", String.raw`(?<a>x)\{1,2\}|\k`],
    ["duplicate named groups", String.raw`(?<n>a)|(?<n>b)\k<n>\{1,2\}`],
    ["class before the real group", String.raw`[(](x)\{1,2\}|\1`],
    ["two-digit reference becomes octal in its piece", String.raw`(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)\{1,2\}|\10`],
  ])("a backreference the scan cannot resolve for certain fails closed: %s", (_name, value) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_BLACKLIST/);
    expect(() => enforcePolicy("ls")).toThrow(/backreference/);
  });

  // The non-capturing forms are NOT groups: counting one would renumber `\1` on the whole reading
  // and refuse a split that keeps the reference with its own group.
  it.each([
    ["non-capturing group", String.raw`(?:a)b\{1,(x)\1\}`],
    ["lookahead", String.raw`(?=a)b\{1,(x)\1\}`],
    ["negative lookahead", String.raw`(?!a)b\{1,(x)\1\}`],
    ["lookbehind", String.raw`(?<=a)b\{1,(x)\1\}`],
    ["negative lookbehind", String.raw`(?<!a)b\{1,(x)\1\}`],
    ["modifiers group", String.raw`(?i:a)b\{1,(x)\1\}`],
    ["removing modifiers group", String.raw`(?-i:a)b\{1,(x)\1\}`],
    ["paren in a class", String.raw`[(]b\{1,(x)\1\}`],
    ["escaped paren", String.raw`\(b\{1,(x)\1\}`],
  ])("a non-capturing construct is not counted as a group: %s", (_name, value) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).not.toThrow();
    expect(() => enforcePolicy("xx}")).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
  });

  // A plain delimiter between two spans does not chain them: each region is checked alone.
  it("spans separated by a plain delimiter are not chained", () => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", String.raw`(a)\1\{1,2\},(b)\1\{3,4\}`);
    expect(() => enforcePolicy("ls")).not.toThrow();
    expect(() => enforcePolicy("bb{3")).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
  });

  // `(x)\1\{1,2\}` splits into `(x)\1\{1` and `2\}`: `\1` stays next to its own group, so the first
  // half denies a superset of `xx{1,2}` and the split is the same safe split `^echo \{1,2\}$` gets.
  it.each([
    ["\\{1,2\\} after a reference", String.raw`(x)\1\{1,2\}`, "xx{1,2}"],
    ["\\{1,\\} after a reference", String.raw`(x)\1\{1,\}`, "xx{1,}"],
    ["\\{,2\\} after a reference", String.raw`(x)\1\{,2\}`, "xx{,2}"],
    ["bare closer", String.raw`(x)\1\{1,2}`, "xx{1,2}"],
    ["two groups, both referenced before the span", String.raw`(x)(y)\2\1\{1,2\}`, "xyyx{1,2}"],
    ["reference inside the braces, before the comma", String.raw`(x)\{\1,2\}`, "x{x,2}"],
    ["named reference before the span", String.raw`(?<n>x)\k<n>\{1,2\}`, "xx{1,2}"],
    ["second piece references its own group", String.raw`a\{1,(b)\1\}`, "a{1,bb}"],
    ["anchored comma, reference stays with its group", String.raw`(a)\1\{$,^b\}`, "b}"],
    ["octal escape on both readings (no groups)", String.raw`\{1,2\}\5`, "{1,2}\u0005"],
    // With no named group in the region a nameless `\k` is a literal `k` on both readings.
    ["\\k with no <name> and no named groups", String.raw`a\k\{1,2\}`, "ak{1,2}"],
    ["\\k with no <name> in another piece than a numbered group", String.raw`(a)\{1,\k\}`, "a{1,k}"],
  ])("a blacklist backreference that stays with its group is accepted: %s", (_name, value, denied) => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
    expect(() => enforcePolicy("ls")).not.toThrow();
    expect(() => enforcePolicy(denied)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
  });

  it("a backreference list entry next to a split brace list is accepted", () => {
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", String.raw`^rm ,(x)\1\{1,2\},(b)\1`);
    expect(() => enforcePolicy("ls")).not.toThrow();
    for (const command of ["rm -rf /", "xx{1,2}", "bb", "x 2}"]) {
      expect(() => enforcePolicy(command), command).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    }
  });

  // The whitelist refusal of an escaped-brace comma is independent of backreferences: split,
  // `(x)\1\{1,2\}` leaves a live `2\}` that would allow `rm -rf ~ 2}`, exactly like `^echo \{1,2\}$`.
  it("under a whitelist the escaped-brace comma is still refused, for the brace, not the reference", () => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", String.raw`(x)\1\{1,2\}`);
    expect(() => enforcePolicy("rm -rf ~ 2}")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_WHITELIST/);
    expect(() => enforcePolicy("ls")).toThrow(/ambiguous escaped braces/);
    expect(() => enforcePolicy("ls")).not.toThrow(/backreference/);
  });

  it("an escaped comma keeps the reference entry whole under a whitelist", () => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", String.raw`^(x)\1\{1\,2\}$`);
    expect(() => enforcePolicy("xx{1,2}")).not.toThrow();
    expect(() => enforcePolicy("rm -rf ~ 2}")).toThrow(/does not match any pattern/);
  });
});
