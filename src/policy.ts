// Command policy enforcement for the agent-facing exec tools.
//
// Policy is configured via two env vars, each a comma-separated list of regex patterns:
//
//   SSH_MCP_COMMAND_WHITELIST -- if set, command MUST match at least one pattern
//   SSH_MCP_COMMAND_BLACKLIST -- if set, command MUST NOT match any pattern
//
// If both are set, the command must pass both checks (whitelist first, then blacklist).
// If neither is set, all commands are allowed -- this is the default and existing behavior.
//
// THIS IS NOT A SECURITY BOUNDARY. It is a regex over a string that a remote shell will
// interpret: a guard rail against an agent going off-script, not containment of a hostile
// one. Blacklists are best effort: `/bin/rm`, `\rm` and `r''m` all evade `^rm `. (Leading
// blanks and line breaks do not: each blacklist pattern is also tested against the command with
// leading whitespace (JS `\s`: also VT, FF, NBSP, BOM, U+2028/9 and other Unicode spaces, which
// PowerShell skips too) stripped and against each left-trimmed line (split on CR, LF, NEL, U+2028,
// U+2029), so `  rm x` and `ls\nrm x` are caught -- see enforcePolicy. Other separators such as
// `;` are not. The line split is shell-blind, so it can also deny a heredoc body, a quoted
// multi-line string or a backslash-newline continuation line that merely starts with a denied
// word: deny-only false positives, accepted. Leading `NAME=value` assignments -- the `env`
// parameter's prefix included -- the reserved words `!` / `time` / `coproc` and the `eval` /
// `exec` / `command` / `builtin` / `env` prefixes do not evade it either, nor does a tab in place
// of a space. Quoted spellings (`'exec' rm`, `\rm`) still do.) A whitelist
// is stronger, but an allowed program can itself run things (`find -exec`, `awk` system(),
// `tar --checkpoint-action`), and an agent that has a shell and the credential by any other
// route is not constrained by anything in this server.
//
// While a whitelist is active, a command that matches it is ALSO refused if it contains
// shell control syntax or starts with a variable assignment (see checkWhitelistedShape).
// SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX=1 turns that extra check off.
//
// ============================================================================
// SCOPE LIMIT -- THIS IS NOT WHOLE-SERVER COVERAGE. READ BEFORE CONFIGURING.
// ============================================================================
// Policy is enforced at the MCP tool boundary for exactly TWO tools: ssh_exec
// and ssh_multi_exec. Every other tool runs unchecked. Most importantly, the
// SFTP tools that MUTATE remote state are NOT policy-checked:
//
//   ssh_write_file -- creates/overwrites an arbitrary remote file
//   ssh_upload     -- creates/overwrites an arbitrary remote file
//   ssh_mkdir      -- creates remote directories
//   ssh_delete     -- unlinks a remote file / rmdirs an empty remote directory
//
// Concretely: SSH_MCP_COMMAND_BLACKLIST=^rm does NOT stop ssh_delete, and
// SSH_MCP_COMMAND_WHITELIST=^ls does NOT stop ssh_write_file. Those tools never
// build a shell command string, so a command-shaped regex has nothing to match;
// closing the gap would require a separate path-policy mechanism, which this
// server deliberately does not have. An admin who must prevent remote mutation
// has to stop these tools from being exposed at all (drop them from the client's
// tool allowlist / run a client that gates them), not rely on these two env vars.
//
// The remaining unchecked tools split into TWO groups with DIFFERENT rationales.
// Do not read them as one exemption:
//
//   (a) Structural -- the same reason as the mutation tools above. ssh_ls,
//       ssh_stat, ssh_read_file and ssh_download build NO shell command at all;
//       they are pure SFTP (listDir / statFile / readFile / downloadFile in
//       src/ssh.ts). There is no command string for a regex to match, and so no
//       `^pattern` an admin could add that would make policy apply to them.
//       Caveat on ssh_download: it is non-mutating on the REMOTE only. It
//       creates or overwrites an arbitrary LOCAL file at an agent-chosen
//       `localPath` (the downloadFile call in src/tools.ts), which no command
//       policy sees and no remote-side control can constrain.
//
//   (b) Ergonomic, and much weaker stakes -- ssh_find, ssh_tail and
//       ssh_service_status DO build shell commands (find / tail / systemctl),
//       but from typed parameters rather than free-form agent input. Gating
//       them would force admins to allow `^find `, `^tail `, `^systemctl `
//       just to keep those tools working, defeating the point of a tight
//       whitelist.
//
// Neither rationale justifies the mutation gap above, which is a genuine
// limitation of the current design.
// ============================================================================
//
// Patterns are JS regexes. Use `^` / `$` for full-string matches; otherwise the regex is
// a substring match. Comma is the delimiter, except where it is part of the regex: inside
// a character class (`[,]`), when escaped (`\,`), or in a `{m,n}` quantifier. Any other
// literal comma, including one inside a group, must be written `\,`, `[,]` or `\x2c`.
// Under a WHITELIST a class or escaped `\{...\}` span whose comma might really be a delimiter is
// refused (see splitPatternList). Under a BLACKLIST the same span is split and accepted: each half
// is a deny of its own, so the split can only deny more -- except where the split changes the
// group a backreference names (its group lands in another entry), which is refused -- while a
// refusal would block every command.
// The brace tracking is a heuristic with known limits: only `\{`, `\}`, `[{]`, `[\{]`, `[}]` and
// `[\}]` are recognized as literal braces -- `\x7b` / `\x7d`, `\u{7b}` and mixed classes such as
// `[{a]` are not -- so for those the general rule is the only guard: write a literal comma as `\,`.
//
// Env-prefix interaction: ssh_exec / ssh_multi_exec check policy against the FINAL command
// string, which includes the `KEY='value' ...` prefix built from their `env` parameter.
// Consequences, all deliberate and load-bearing:
//   - a `^`-anchored whitelist stops matching the moment `env` is used, because the string
//     now starts with the first env-var name. enforcePolicy says so in the rejection when
//     the caller passes `envPrefixApplied` (see PolicyContext below).
//   - even a pattern that tolerates the prefix is refused under a whitelist by default,
//     because `env: { LD_PRELOAD: ... }` or `env: { PATH: ... }` changes what an allowed
//     command actually runs.
//   - a blacklist can trip on metacharacters that are actually inert, because they sit
//     inside a single-quoted env value that the remote shell will never interpret.

const ALLOW_SHELL_SYNTAX_VAR = "SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX";

// Deliberately blind to quoting. The remote login shell is unknown and quoting rules differ
// between shells: `'\''; reboot #'` is a quoted string to sh, but fish reads `\'` inside
// single quotes as an escape and runs `reboot`, and cmd.exe does not treat `'` as a quote at
// all. Parens are included because they are command substitution in fish and PowerShell, and
// `@{` because a PowerShell hash literal runs its values while the argument is evaluated.
// VT, FF, NEL (U+0085), U+2028 and U+2029 are refused too, as fail-safe line terminators.
// Measured 2026-12 on Windows 11: Windows PowerShell 5.1 (both `-File` with a UTF-8 BOM script
// and `-Command`) reads every one of them as argument whitespace -- `Write-Output A<sep>Write-Output
// B` printed the three arguments, it did not run a second command -- and cmd.exe echoed VT / FF
// literally (pwsh 7 was not installed to measure). They are refused anyway: some other shell or
// parser may end a line on them, and no legitimate command needs them.
const SHELL_CONTROL_SYNTAX = /\$[([{]|@\{|[;&|`<>()\r\n\v\f\u0085\u2028\u2029]/;

// An assignment at the start of the command -- `NAME=`, `NAME+=` or `NAME[i]=` -- which the
// shell applies to the command that follows, the way LD_PRELOAD and PATH redirect an allowed
// program. The `export` / `env` spellings are the same redirection by another name
// (`env LD_PRELOAD=... ls`), so a leading `export` or `env` followed by another word is refused
// too. A word that merely STARTS with one (`environment`) is unaffected, and a later `env`
// argument (`ls env x`) is untouched: only the leading run of words is looked at.
//
// That run may hold words the shell looks THROUGH, and the assignment still applies (all measured
// with GNU bash 5.3 and dash; src/tests/policy-prefix-words.test.ts runs the probes):
// - the bash reserved words `!`, `time` (with `-p` / `--`) and `coproc`
//   (`! LD_PRELOAD=x ls`, `time -- LD_PRELOAD=x ls`);
// - the builtins that run their operands as a command -- `eval` (which also RE-PARSES them, so
//   `eval 'LD_PRELOAD=x' ls` and `eval ' LD_PRELOAD=x' ls` apply it), `exec`, `command` and
//   `builtin` -- with their options (`exec -a NAME`, `command -p`, `--`), in front of an
//   assignment or of `env` (`command env LD_PRELOAD=x ls`, `exec env ...`).
// So startsWithAssignment walks the blank-separated words, skipping those, and refuses on the
// first word that is an assignment or `env` / `export`. Quote-blind like SHELL_CONTROL_SYNTAX: a
// word is compared with every quote, backslash and `$` removed, since a quoted BUILTIN name still
// runs the builtin (`'eval'`, `e\val`, `$'eval'`, `\env`), and `eval` re-reads quoted text. A word
// left empty by that (a quoted blank) is skipped too. A word the shell EXPANDS -- a `$` parameter,
// a `{a,b}` brace or a `*` / `?` / `[` glob (matched against the remote cwd, where the ungated
// SFTP tools can plant a file named `eval` or `X=1`) -- is unknown: it may become `eval` / `env`
// (`{eval,} X=1 ls`, `ev?l X=1 ls`), so it is skipped like a prefix word, and it may become the
// assignment itself under a re-parse (`eval $X ls`, `eval {X=1,} ls`, `eval X?1 ls`). So an
// unknown word holding `=`, or one after `eval` or after another unknown word, is refused outright.
// A bare `[` / `[[` is the test command, not a glob. Unknown means fail closed.
// An external wrapper (`nohup env ...`, `/usr/bin/env ...`, `sudo`) is NOT seen through: that set
// is open-ended, and the guard rail there is the whitelist pattern.
// It matters only to a whitelist pattern not anchored at `^`, which can match past the prefix.
const ASSIGNMENT_WORD = /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/;
const PREFIX_WORDS = new Set(["!", "time", "coproc", "eval", "exec", "command", "builtin"]);
const QUOTING_CHARS = /['"\\$]/g;
// bash splits words on space, tab and newline only: a Unicode blank (NBSP, U+3000, ...) stays
// inside a word, so JS `\s` here would read one bash word as two (`exec -a N<NBSP>foo env ...`).
const WORD = /[^ \t\n]+/g;
// A subscripted name whose `[...]` runs past this word: bash reads `a[ 1 ]=3` as ONE assignment.
const OPEN_SUBSCRIPT = /^[A-Za-z_][A-Za-z0-9_]*\[[^\]]*$/;
// What makes a word expand: a parameter, a brace, a glob. Tested on the RAW word for `$` (so a
// quoted `'$'` counts, which only refuses more) and on the dequoted word for the rest.
// Tilde is left out: `~+` / `~-` do expand (to $PWD / $OLDPWD, which `eval ~+ ls` re-parses), but
// a fresh remote shell starts in the login directory with OLDPWD unset, and a caller who could
// choose either value could already choose the command.
const EXPANDING_WORD = /[{*?[]/;

// A word that may be the ARGUMENT of an option (`exec -a NAME`, or `env -u NAME` / `-C DIR` hidden
// in an unknown word): true when the shell may make it more than one word, or it holds `=`. That
// is an expansion (`$`, backtick, brace, glob), which can split it (`exec -a {N,env,X=1} ls` runs
// `exec -a N env X=1 ls`), or ANY quote or backslash: `exec -a 'N foo' env X=1 ls` passes `N foo`
// as one word, so the blank-split walk would read `foo'` as the command word. Quote-blind, so even
// a balanced quote is refused: shells disagree about where a quoted word ends (fish reads `\'`
// inside single quotes as an escape), and a NAME never needs quoting.
function optionArgumentMayHide(raw: string): boolean {
  if (/[$`'"\\]/.test(raw)) return true;
  return EXPANDING_WORD.test(raw) || raw.includes("=");
}

function startsWithAssignment(command: string): boolean {
  const words = [...command.matchAll(WORD)];
  let afterPrefix = false;
  // Set once `eval`, or a word that may expand to it, has been seen: what follows is re-parsed.
  let mayReparse = false;
  // Set once an unknown (expanding) word has been seen: it may have been `env`, `exec -a`, or any
  // option of theirs, so from then on every option word may take the next word as its argument.
  let afterUnknown = false;
  // The next word may be an option's argument rather than a command word or a prefix word.
  let pendingArgument = false;
  for (let i = 0; i < words.length; i++) {
    const raw = words[i][0];
    const word = raw.replace(QUOTING_CHARS, "");
    const maybeArgument = pendingArgument;
    pendingArgument = false;
    // An argument is checked, not skipped unread: it may split into several words. A plain one
    // is then consumed below. It may equally be the word it looks like (a prefix word, an option,
    // `env`), so it falls through to those checks first: walking on can only refuse more.
    if (maybeArgument && optionArgumentMayHide(raw)) return true;
    if (ASSIGNMENT_WORD.test(word)) return true;
    // Tested at most once: the walk ends on this word either way.
    if (OPEN_SUBSCRIPT.test(word)) {
      return ASSIGNMENT_WORD.test(command.slice(words[i].index).replace(QUOTING_CHARS, ""));
    }
    // Followed by another word, or by a trailing blank (`env `), as the old `(?:export|env)\s`
    // anchor refused. A bare `env` / `export` with nothing after it only prints.
    if (word === "env" || word === "export") return i < words.length - 1 || /[ \t\n]$/.test(command);
    // The test command, not a glob. (As an argument it was refused above, as a glob would be.)
    if (word === "[" || word === "[[") return false;
    if (raw.includes("$") || EXPANDING_WORD.test(word)) {
      if (mayReparse || word.includes("=")) return true;
      afterPrefix = true;
      mayReparse = true;
      afterUnknown = true;
      // It may end in an option that takes the next word (`{exec,-a} N env ...`, `$'-a' N ...`).
      pendingArgument = true;
      continue;
    }
    if (PREFIX_WORDS.has(word) || word === "") {
      afterPrefix = true;
      if (word === "eval") mayReparse = true;
      continue;
    }
    // An option of a prefix word: `time -p`, `command -p`, `exec -cl`, `--`. `exec -a NAME` takes
    // an argument: the rest of the word after the `a` (`-aNAME`, `-caNAME`), or the NEXT word
    // when the `a` ends the cluster (`-a NAME`, `-ca NAME`); after an unknown word ANY option
    // may (`{env,} -u NAME`, `{env,} -C DIR`, `--unset NAME`). That next word is checked by
    // optionArgumentMayHide above. A quote or backslash in the option word itself is refused:
    // an attached argument may hold a blank (`-a'N foo'`) and `"-a"` is still `-a`. No option of
    // a prefix word holds `=`, but after an unknown word (which may become `env`) one can be
    // env's `--split-string=X=1\ ls` / `-SX=1\ ls`, which applies `X=1` itself: refused too.
    if (afterPrefix && word.startsWith("-")) {
      if (word.includes("=") || /['"\\]/.test(raw)) return true;
      if (afterUnknown || /^-[A-Za-z]*a$/.test(word)) pendingArgument = true;
      continue;
    }
    // A plain word where an argument may stand: consumed as that argument. If it was really the
    // command word, walking on past it can only refuse more.
    if (maybeArgument) continue;
    return false;
  }
  return false;
}

// Blacklist only: a run of leading words the shell runs the command word AFTER -- the reserved
// words and builtins above (with the options bash accepts: `time -p --`, `exec -cl -a NAME --`
// with `-aNAME` / `-ca NAME`, `command -p --`), `env` (with `-i`, `-v`, `-`, `--`, and `-u NAME` / `-C DIR` / `--unset=` /
// `--chdir=`, which take an argument; `-S` is not split), and `NAME=value` assignments whose
// value is any mix of '...', "...", backslash escapes and bare non-blank text. That covers shellQuote's
// `'a'\''b'`, so the prefix the `env` parameter builds is one of these runs. A blacklist is also
// tested with the run stripped, so `FOO=1 rm x`, `time rm x`, `exec rm x`, `env rm x` and an
// `env`-prefixed `rm x` meet a `^rm ` anchor. `command -v rm` is left alone (it prints, it does
// not run rm). Deny-only and shell-blind like LEADING_BLANKS: a misparse adds a candidate, it
// never removes one. Quoted, brace and glob spellings (`'exec' rm`, `{exec,} rm`) are not
// stripped, like `\rm` itself. Linear:
// every word must end in a blank, the alternatives are told apart by their first characters, and
// a value holds no unquoted blank.
const LEADING_COMMAND_PREFIX =
  /^(?:(?:!|time(?:\s+-p)?(?:\s+--)?|coproc|eval(?:\s+--)?|exec(?:\s+-(?:[cl]*a\s*\S+|[cl]+))*(?:\s+--)?|command(?:\s+-p)?(?:\s+--)?|builtin(?:\s+--)?|env(?:\s+(?:-[iv]*[uC]\s*\S+|--(?:unset|chdir)=\S+|-[iv]+|-(?=\s)))*(?:\s+--)?|[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=(?:'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|[^\s'"\\])*)\s+)+/;

// A counted quantifier: `{n}`, `{n,}` or `{n,m}`. Consumed whole, so a comma in it stays part of
// the pattern and its `}` is never read as closing an escaped `\{`. `{,n}` is not one in JS (it
// matches literally), so that comma stays a delimiter, as it always has been.
const COUNTED_QUANTIFIER = /\{\d+(?:,\d*)?\}/y;

/** A group or `\k<>` name backreferenceCrossesSplit can match by exact text: a plain ASCII
 *  identifier. An escaped or non-ASCII name is one JS accepts but exact text cannot resolve. */
const PLAIN_GROUP_NAME = /^[A-Za-z_$][\w$]*$/;

// A delimiter comma followed (after the whitespace parsePatterns trims) by `^`. Read as one
// literal-comma pattern, `,^` matches nothing -- the literal comma is consumed, then `^` asserts
// the start of the string -- so unless an unnested `|` lies anywhere in an open escaped brace's
// span (before or after the comma; splitPatternList refuses that under a whitelist) the split is
// the only reading that means anything. The same holds for a comma right after an unescaped `$` (splitPatternList checks
// that one by position): patterns compile without the `m` flag, so `$` asserts the end of the
// string and no literal comma can follow it. `\$,` is a literal dollar and gets no such pass.
const ANCHORED_ENTRY_AFTER_COMMA = /,\s*\^/y;

// Unescaped in a class after an unescaped comma, these suggest the comma ended an entry and
// the text after it is the next pattern. Punctuation such as `[,;]` or `[, ]` does not.
const PATTERN_TEXT_AFTER_CLASS_COMMA = /[A-Za-z0-9_,[^]/;

// The content (between `[` and `]`) of a class that is only a literal `{` -- `[{]`, `[\{]` -- or
// only a literal `}`. Such a class is a literal brace by another spelling, so splitPatternList
// lets it open (or close) the same tracked span an escaped `\{` (or `\}`) does. A negated class
// (`[^{]`) starts with `^` and never matches these.
const CLASS_OPEN_BRACE = /^(?:\\?\{)+$/;
const CLASS_CLOSE_BRACE = /^(?:\\?\})+$/;

// What a shell skips before a command word plus the line breaks that end the previous command.
// Stripped from the front of the copies a blacklist is also tested against. JS `\s` (tab, LF, VT,
// FF, CR, space, NBSP, BOM, U+2028/9 and every Zs space): PowerShell skips VT/FF/NBSP/Zs as
// leading blanks where sh does not, and stripping more can only deny more.
const LEADING_BLANKS = /^\s+/;

// Line terminators a blacklist splits the command on: CR, LF, and the NEL / U+2028 / U+2029 that
// PowerShell also treats as newlines. Deny-only, like LEADING_BLANKS.
const LINE_BREAK = /[\r\n\u0085\u2028\u2029]/;

// FIVE SCANNERS, ONE SET OF RULES. hasLooseQuantifier, alternationBeforeBraceClose,
// backreferenceCrossesSplit, hasUnnestedAlternation and splitPatternList each walk a pattern with
// their own copy of the same lexical rules: a backslash consumes the character after it, a class
// runs from `[` to the first unescaped `]` and hides everything inside it, a counted quantifier
// (COUNTED_QUANTIFIER) is consumed whole, and a class that is only a brace (CLASS_OPEN_BRACE /
// CLASS_CLOSE_BRACE) is that brace. They agree today. A change to any of those rules must be made
// in every scanner that has it, or the whitelist refusal and the blacklist split will disagree
// about where a span ends. (One shared tokenizer, or a list delimiter that cannot appear in a
// regex, would remove the duplication; that rewrite needs its own pass, since every heuristic
// here is pinned by the policy tests.)

/** Why a pattern that `new RegExp` accepted was still refused. */
const LOOSE_QUANTIFIER_NOTE =
  "an unbalanced { ... } (an unclosed or invalid quantifier; write {n,m} or escape the brace as \\{)";

/**
 * True when the pattern holds a `{` that starts like a quantifier (a digit
 * follows) but does not end as a well-formed `{n}` / `{n,}` / `{n,m}`.
 *
 * JS compiles `new RegExp("a{1,2")` -- an unclosed quantifier -- as the
 * LITERAL `a{1,2`, raising no SyntaxError, so the malformed-entry guard below
 * would miss it and the operator's deny would silently not apply while the
 * server reported its policy in effect. Scanning for the shape a typo produces
 * closes that hole. A `{` not followed by a digit is left alone: `a{,3}` and
 * `^a{` are literal text in JS, and patterns that use them are documented and
 * tested as working.
 *
 * The digit-run is not bounded on purpose. Measured against V8: `{n}`, `{n,}` and
 * `{n,m}` stay quantifiers for every digit count tried, including 20 digits
 * (`/^a{99999999999999999999}$/` still cannot match its own literal text), so
 * there is no numeric range where V8 reads the brace as literal and this scan
 * would miss it. `{n,m}` with an empty or reversed range (`{2,0}`) is not literal
 * either -- `new RegExp` rejects it, which the malformed-entry guard already catches.
 */
function hasLooseQuantifier(src: string): boolean {
  let inClass = false;
  let i = 0;
  while (i < src.length) {
    const c = src[i] as string;
    if (c === "\\") {
      // A backslash escapes the NEXT character, so consume both and skip the
      // escaped character whatever it is. Later chars are unaffected: `\{1`
      // is an escaped brace, never a quantifier, and `\]` is a literal `]`
      // that does NOT close a class. Advancing only past the backslash
      // misread both -- `\{1` as a loose quantifier and `\]` as the class
      // end -- so a well-formed pattern such as `^[a\]b{2,3]$` (whose `{2,3}`
      // is legal class content) was refused, and the refusal's own advice
      // ("escape the brace as \{") reproduced the refusal. A trailing lone
      // backslash has nothing to escape, so `i++` covers it.
      i += 2;
      continue;
    }
    if (inClass) {
      if (c === "]") inClass = false;
      i++;
    } else if (c === "[") {
      inClass = true;
      i++;
    } else if (c === "{") {
      const rest = src.slice(i);
      const quantifier = /^\{\d+(?:,\d*)?\}/.exec(rest);
      if (quantifier) {
        i += quantifier[0].length;
      } else if (/^\{\d/.test(rest)) {
        return true;
      } else {
        i++;
      }
    } else {
      i++;
    }
  }
  return false;
}

/**
 * The `\}` or `}` that would close an escaped brace left open before `from`, in the one-entry
 * reading that keeps commas literal: `end` is the index just past it and `escaped` says whether
 * it is a top-level `\}` (not `}`, `[}]` or `[\}]`). Null when nothing closes it or when no
 * alternation reaches it first: a closer is returned only when an unnested `|` (not inside a
 * group opened at or after `from`) lies before it, i.e. when the one-entry reading has a branch
 * that skips the dead `,^` / `$,` -- or, with `anyCloser`, whether or not one does (the extent of
 * the one-entry reading the backreference check needs). Mirrors splitPatternList's brace rules: escapes are consumed
 * whole (so `\\}` is an escaped backslash then a BARE `}`), classes skipped, a counted quantifier
 * never closes, and a bare `}` after a literal bare `{` closes that `{` instead.
 */
function alternationBeforeBraceClose(
  raw: string,
  from: number,
  anyCloser = false,
): { end: number; escaped: boolean } | null {
  let depth = 0;
  // `anyCloser` returns the closer whether or not an alternation reaches it first.
  let sawAlternation = anyCloser;
  let bareBraceOpen = false;
  let inClass = false;
  let classStart = 0;
  for (let i = from; i < raw.length; i++) {
    const c = raw[i];
    if (c === "\\") {
      if (!inClass && raw[i + 1] === "}") return sawAlternation ? { end: i + 2, escaped: true } : null;
      i++;
    } else if (inClass) {
      if (c === "]") {
        inClass = false;
        // `[}]` / `[\}]` closes the brace the way `\}` does.
        if (CLASS_CLOSE_BRACE.test(raw.slice(classStart + 1, i))) {
          return sawAlternation ? { end: i + 1, escaped: false } : null;
        }
      }
    } else if (c === "[") {
      inClass = true;
      classStart = i;
    } else if (c === "(") {
      depth++;
    } else if (c === ")") {
      // Closing a group opened before `from` puts later `|` at the level that encloses the brace.
      depth = Math.max(0, depth - 1);
    } else if (c === "|") {
      if (depth === 0) sawAlternation = true;
    } else if (c === "{") {
      COUNTED_QUANTIFIER.lastIndex = i;
      const quantifier = COUNTED_QUANTIFIER.exec(raw);
      if (quantifier) i += quantifier[0].length - 1;
      else bareBraceOpen = true;
    } else if (c === "}") {
      if (bareBraceOpen) bareBraceOpen = false;
      else return sawAlternation ? { end: i + 1, escaped: false } : null;
    }
  }
  return null;
}

/**
 * True when splitting raw[from, to) at `cuts` (the delimiter commas inside it) changes what a
 * backreference outside a character class refers to: a `\N` (the whole digit run) or `\k<name>`
 * whose target group, resolved in the one-entry reading of the region, is not the group it
 * resolves to in its own piece. That covers a reference whose group lands in another piece, a
 * forward reference the split turns into an octal escape, and a renumbering (`\1` in a later piece
 * naming that piece's first group, not the region's). A reference that resolves to no group on
 * both readings (`\5` with no fifth group: an octal escape either way) is unchanged. Inside a class
 * `\1` is an octal escape and `\k` a literal `k`, so classes are skipped; escapes are consumed whole,
 * so `\\1` is a backslash then `1`.
 *
 * Groups are `(` not followed by `?`, plus EVERY `(?<` not followed by `=` / `!` (a lookbehind):
 * JS also accepts a group name spelled with an escape (backslash-u0061 is `a`) or holding non-ASCII
 * text, and missing one shifts every `\N` after it. `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!` and the
 * ES2025 modifiers groups (`(?i:`, `(?-i:`) capture nothing. Blacklist fail-open is the dangerous
 * direction, so anything this scan cannot resolve for certain flags the region (when it holds any
 * `\N` or `\k`): a group or `\k<>` name that is not a plain ASCII identifier (an escape or a
 * non-ASCII char, which exact-text matching cannot resolve), any other `(?` form, a `\k` with no
 * `<name>` or a `\k<>` naming no group while the region has named groups (with none, both are
 * literal text on either reading), or a name used by two groups (ES2025 duplicate named groups).
 */
function backreferenceCrossesSplit(raw: string, from: number, to: number, cuts: number[]): boolean {
  const groups: { pos: number; name: string | null }[] = [];
  const refs: { pos: number; num: number | null; name: string | null }[] = [];
  /** Something the scan cannot resolve for certain; flags the region if it holds any reference. */
  let uncertain = false;
  let inClass = false;
  for (let i = from; i < to; i++) {
    const c = raw[i];
    if (c === "\\") {
      if (!inClass) {
        const rest = raw.slice(i + 1, to);
        const digits = /^[1-9]\d*/.exec(rest);
        if (digits) refs.push({ pos: i, num: Number(digits[0]), name: null });
        else if (rest[0] === "k") {
          const named = /^k<([^>]*)>/.exec(rest);
          const name = named ? (named[1] as string) : null;
          // A nameless `\k` is a literal `k` while the region has no named group (it names nothing on
          // either reading) and a syntax error once it has one: the names check below flags that.
          if (name !== null && !PLAIN_GROUP_NAME.test(name)) uncertain = true;
          refs.push({ pos: i, num: null, name });
        }
      }
      i++;
    } else if (inClass) inClass = c !== "]";
    else if (c === "[") inClass = true;
    else if (c === "(") {
      if (raw[i + 1] !== "?") groups.push({ pos: i, name: null });
      else {
        const rest = raw.slice(i + 2, to);
        if (/^(?:[:=!]|<[=!])/.test(rest)) continue;
        if (/^[A-Za-z]*(?:-[A-Za-z]*)?:/.test(rest)) continue;
        const named = rest[0] === "<" ? /^<([^>]*)>/.exec(rest) : null;
        if (!named) {
          uncertain = true;
          continue;
        }
        const name = named[1] as string;
        if (!PLAIN_GROUP_NAME.test(name)) uncertain = true;
        groups.push({ pos: i, name });
        // Skip the name: its text is not pattern syntax (`[` in it would open no class).
        i += 1 + named[0].length;
      }
    }
  }
  if (refs.length === 0) return false;
  const names = groups.flatMap((g) => (g.name === null ? [] : [g.name]));
  if (new Set(names).size !== names.length) uncertain = true;
  if (names.length > 0 && refs.some((r) => r.num === null && (r.name === null || !names.includes(r.name)))) {
    uncertain = true;
  }
  if (uncertain) return true;
  const pieceOf = (pos: number) => cuts.filter((p) => p < pos).length;
  /** The position of the group `ref` names among `pool`, or -1 when it names none (octal/literal). */
  const target = (ref: (typeof refs)[number], pool: typeof groups): number => {
    if (ref.num !== null) return ref.num <= pool.length ? (pool[ref.num - 1] as (typeof groups)[number]).pos : -1;
    // A nameless `\k` reaches here only with no named group in the region: a literal `k`.
    if (ref.name === null) return -1;
    return pool.find((g) => g.name === ref.name)?.pos ?? -1;
  };
  return refs.some((ref) => {
    const piece = pieceOf(ref.pos);
    return (
      target(ref, groups) !==
      target(
        ref,
        groups.filter((g) => pieceOf(g.pos) === piece),
      )
    );
  });
}

/**
 * True when raw[from, to) holds a `|` that is not escaped, not in a class and not inside a group
 * opened within the span -- the backward half of alternationBeforeBraceClose's rule. A `)` closing
 * a group opened before `from` leaves later `|` at the level that encloses the brace, so it counts.
 */
function hasUnnestedAlternation(raw: string, from: number, to: number): boolean {
  let depth = 0;
  let inClass = false;
  for (let i = from; i < to; i++) {
    const c = raw[i];
    if (c === "\\") i++;
    else if (inClass) inClass = c !== "]";
    else if (c === "[") inClass = true;
    else if (c === "(") depth++;
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === "|" && depth === 0) return true;
  }
  return false;
}

/** A literal-brace span splitPatternList flagged: its raw text and [start, end) in the raw value;
 *  whether neither end is a top-level escape (`[{]...[}]`, `[{]...}`), which the refusal calls
 *  "literal" not "escaped"; and whether the opener is the top-level escape `\{` (not a class). */
interface BraceSpan {
  text: string;
  start: number;
  end: number;
  literal: boolean;
  openerEscaped: boolean;
}

/**
 * Split a pattern list on the commas that are delimiters, leaving alone the commas that
 * belong to a regex: escaped (`\,`), inside a character class (`[,]`), or in a `{m,n}`
 * quantifier.
 *
 * A typo'd `[` puts the scan in class mode until the next `]`, however many entries away,
 * and the merged text is often a VALID regex: `^rm[,^reboot,^mkfs[.]` is one class, and the
 * deny entries inside it would silently stop applying. A class holding an unescaped comma is
 * therefore returned in `ambiguousClasses` when EITHER its content suggests a swallowed
 * separator (an unescaped `[` before the comma, or pattern-like text after it) OR a real
 * top-level entry follows the class. The content heuristic alone covers the plain swallow
 * (`^rm[,reboot]` -- `reboot` reads as pattern text), but not one whose comma is followed only
 * by shell punctuation: `^rm[abc,>],^df` and `^rm[,>|],^df` both compile to a class that never
 * denies `rm`, and only the "another entry follows" rule catches them. The cost is that the
 * documented `[,]` idiom is refused in a MULTI-entry list (`^foo[,]bar$,^df$`), where its
 * comma could equally be a delimiter. The content heuristic applies even to a SINGLE-entry
 * value: an unescaped letter, digit, `_`, `,`, `[` or `^` after a class comma refuses the
 * whole policy, so `^[a-z,_]+$` and `^[,a-z]+$` are refused while `^[a-z_,]+$` and
 * `^[a-z,. -]+$` (only `]` or punctuation after the comma) are accepted. Write the comma as `\,` (`^[a-z\,_]+$`,
 * `[a\,b]`) and the class is accepted anywhere, single-entry or in a list. A class that
 * never closes needs no check: it fails to compile.
 *
 * An escaped brace is the same trap outside a class: `^echo \{1,2\}$` reads as one literal-brace
 * pattern, but its comma is a delimiter, and the split leaves a live `2\}$` that matches any
 * command containing `2}` -- a whitelist that allows `rm -rf ~ 2}`. So a top-level comma after
 * an escaped `\{` that a later `\}` or bare `}` closes is returned in `ambiguousBraces`, which the
 * caller refuses under a whitelist only. A bare `}` closes only when it is not already spoken for: a counted
 * quantifier (`{2}`, `{1,3}`) is consumed whole, and a bare `}` after a literal bare `{` in the
 * same entry (`a{x}`) closes that `{`, so `^echo \{$,^a{2}$` is two entries. A class that is
 * only a literal brace is the same brace by another spelling: `[{]` / `[\{]` opens the span like
 * `\{`, and `[}]` / `[\}]` closes it like `\}`, so `^echo [\{],2\}$` (split: a live `2\}$`) is
 * refused just as `^echo \{1,2\}$` is, under every rule below. A negated `[^{]` is not a brace.
 *
 * Under a BLACKLIST none of the brace spans (`ambiguousBraces`, `alternationBraces`,
 * `unclosedBraces`) is refused: each piece of the split is a deny of its own, so the split denies
 * at least what the one-entry reading would -- except across a backreference, which is refused --
 * and refusing the list would fail closed for EVERY command. The exception: a split renumbers
 * capture groups and turns a forward `\2` into an octal escape, so `\{\2(a),(b)\1\}` (one pattern
 * denying `{a,ba}`) splits into two halves that both miss it. A span whose split changes the
 * group a backreference outside a class (`\N`, `\k<name>`) names -- its group lands in another
 * piece, a forward reference becomes an octal escape, or a later piece renumbers it -- is returned
 * in `backreferenceBraces`, which the caller refuses under a blacklist (backreferenceCrossesSplit).
 * A reference that keeps naming its own group in its own piece does not: `(x)\1\{1,2\}` splits
 * into `(x)\1\{1` and `2\}` and is accepted like `^echo \{1,2\}$`, as is `a\{1,(b)\1\}`. A
 * backreference in a list with no brace span (`(a)\1,^rm `) is untouched, as it was at 83d42bb.
 * `[{],[}]` and `\{,\}` (deny any command containing a brace) are the reason blacklist spans are
 * split at all: both worked before the brace tracking existed and must keep working. `ambiguousClasses` is different -- a
 * swallowed delimiter there DROPS deny entries -- so it is refused under both lists.
 *
 * A comma followed by `^` (ANCHORED_ENTRY_AFTER_COMMA), or right after an unescaped `$`, never
 * makes a span ambiguous on its own, and ends the open escaped brace: outside an alternation the
 * one-entry reading would need `,^` or `$,` to match, which it cannot, so `^echo \{$,^echo \}$`
 * is the two entries `echo {` and `echo }`, `^printf \{$,uptime` is `printf {` and `uptime`,
 * while `^echo \{1,2\}$` (neither) is still refused. Inside an alternation the one-entry reading
 * CAN match: in `^x\{$,^b|c\}$` the `c\}$` branch skips the dead `$,^`, and in `^x\{a|$,^b\}$`
 * the `^x\{a` branch does while the split's `^x\{a|$` matches every command. So when an unnested
 * `|` sits anywhere in the open-brace span -- between the `\{` and such a comma, or between the
 * comma and the `\}` / `}` that would close the brace -- the span is returned in
 * `alternationBraces`, which the caller refuses under a whitelist only: under a blacklist the
 * split reading denies at least as much -- except across a backreference. A `|` AFTER the closer
 * makes the one-entry reading live too, and a backreference there can make it match every
 * command: in `(a)\{$,^b\}|\1` the `\1` branch names a group that did not participate, so it
 * matches the empty string, while split (`^b\}|\1`) it names no group at all. So EVERY brace an
 * anchored comma cuts, with or without an alternation, is also recorded in `cutBraces` (the
 * opener to the closer that would end it, or just past the comma when none does) for the
 * backreference check alone, and the caller refuses it under a blacklist when the split changes
 * what a reference names.
 *
 * An escaped brace that never closes is returned in `unclosedBraces` when a delimiter followed
 * it: `^echo \{1,2$` splits into `^echo \{1` plus a live `2$`. The caller refuses that under a
 * whitelist only, where the stray tail broadens what may run; under a blacklist it can only deny
 * more -- except across a backreference, which is refused -- and `a\{1,2` is pinned there as
 * accepted (tools-hardening.test.ts).
 *
 * Known limits of the brace heuristic, deliberately left alone: only `\{`, `\}`, `[{]`, `[\{]`,
 * `[}]` and `[\}]` are tracked as literal braces. `\x7b` / `\x7d`, `\u{7b}` / `\u{7d}` and mixed
 * classes such as `[{a]` are not, so `^echo \x7b1,2\x7d$` splits without a refusal. The general
 * rule covers them: a comma meant literally must be written `\,` (or `[,]` / `\x2c`).
 */
function splitPatternList(raw: string): {
  entries: string[];
  ambiguousClasses: string[];
  ambiguousBraces: BraceSpan[];
  unclosedBraces: BraceSpan[];
  alternationBraces: BraceSpan[];
  backreferenceBraces: BraceSpan[];
} {
  const entries: string[] = [];
  const ambiguousClasses: string[] = [];
  const ambiguousBraces: BraceSpan[] = [];
  const unclosedBraces: BraceSpan[] = [];
  const alternationBraces: BraceSpan[] = [];
  /** Open braces an anchored comma (`,^` / `$,`) cut; never refused themselves, only checked
   *  for a backreference the cut would change. */
  const cutBraces: BraceSpan[] = [];
  /** Index of the last `$` read as an end anchor (unescaped, outside a class), or -1. */
  let lastAnchorDollar = -1;
  /** Index of the open escaped `\{` (or `[{]` / `[\{]` class) outside a class, or -1; the index
   *  just past that opener; whether that opener is the top-level escape `\{` (not a class); and
   *  whether a delimiter followed it. */
  let braceStart = -1;
  let braceBodyStart = -1;
  let braceOpenerEscaped = false;
  let braceHasComma = false;
  /** A literal bare `{` (not a counted quantifier) is open in the current entry. */
  let bareBraceOpen = false;
  /** The span from the open brace to `end`; `closerEscaped` when a top-level `\}` closes it. */
  const braceSpan = (end: number | undefined, closerEscaped: boolean): BraceSpan => ({
    text: raw.slice(braceStart, end),
    start: braceStart,
    end: end ?? raw.length,
    literal: !braceOpenerEscaped && !closerEscaped,
    openerEscaped: braceOpenerEscaped,
  });
  const closeBrace = (end: number, closerEscaped: boolean) => {
    if (braceStart >= 0 && braceHasComma) ambiguousBraces.push(braceSpan(end, closerEscaped));
    braceStart = -1;
    braceHasComma = false;
  };
  /** Every index at which a real top-level entry was cut. */
  const topLevelCommas: number[] = [];
  /** Classes that closed: span in the raw string, whether the forward scan's content
   *  heuristic fired, and whether the class held any unescaped comma at all. */
  const classSpans: { start: number; end: number; heuristic: boolean; hasComma: boolean }[] = [];
  let start = 0;
  let inClass = false;
  let classStart = 0;
  let classHasComma = false;
  let classHasBracket = false;
  let classIsAmbiguous = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c === "\\") {
      // Inside a class an escaped brace is just a member, so only top-level ones are tracked.
      if (!inClass && raw[i + 1] === "{" && braceStart < 0) {
        braceStart = i;
        braceBodyStart = i + 2;
        braceOpenerEscaped = true;
      } else if (!inClass && raw[i + 1] === "}") closeBrace(i + 2, true);
      i++;
    } else if (inClass) {
      if (c === "]") {
        inClass = false;
        classSpans.push({ start: classStart, end: i, heuristic: classIsAmbiguous, hasComma: classHasComma });
        // A class that is only a literal brace is the same trap as `\{` / `\}`: `^echo [\{],2\}$`
        // split into `^echo [\{]` plus a live `2\}$`.
        const content = raw.slice(classStart + 1, i);
        if (CLASS_OPEN_BRACE.test(content)) {
          if (braceStart < 0) {
            braceStart = classStart;
            braceBodyStart = i + 1;
            braceOpenerEscaped = false;
          }
        } else if (CLASS_CLOSE_BRACE.test(content)) {
          closeBrace(i + 1, false);
        }
      } else {
        if (classHasComma ? PATTERN_TEXT_AFTER_CLASS_COMMA.test(c) : c === "," && classHasBracket) {
          classIsAmbiguous = true;
        }
        classHasComma ||= c === ",";
        classHasBracket ||= c === "[";
      }
    } else if (c === "[") {
      inClass = true;
      classStart = i;
      classHasComma = false;
      classHasBracket = false;
      classIsAmbiguous = false;
    } else if (c === "{") {
      COUNTED_QUANTIFIER.lastIndex = i;
      const quantifier = COUNTED_QUANTIFIER.exec(raw);
      if (quantifier) i += quantifier[0].length - 1;
      else bareBraceOpen = true;
    } else if (c === "}") {
      // `\{1,2}` is the same literal-brace reading with a bare closer, unless this `}` closes
      // a literal bare `{` of its own entry.
      if (bareBraceOpen) bareBraceOpen = false;
      else closeBrace(i + 1, false);
    } else if (c === "$") {
      lastAnchorDollar = i;
    } else if (c === ",") {
      bareBraceOpen = false;
      ANCHORED_ENTRY_AFTER_COMMA.lastIndex = i;
      if (ANCHORED_ENTRY_AFTER_COMMA.test(raw) || lastAnchorDollar === i - 1) {
        if (braceStart >= 0) {
          // The split cuts the open brace here, so the one-entry reading -- this comma literal, up to
          // the closer that would end the brace, or just past the comma when none does -- is a span
          // the backreference check must see: `(a)\{$,^b\}|\1` read whole denies every command
          // (`\1` names a group that did not participate), while split its `\1` names no group.
          const anyCloser = alternationBeforeBraceClose(raw, i + 1, true);
          cutBraces.push(braceSpan(anyCloser?.end ?? i + 1, anyCloser?.escaped ?? false));
          const closer = alternationBeforeBraceClose(raw, i + 1);
          if (closer) alternationBraces.push(braceSpan(closer.end, closer.escaped));
          // A `|` BEFORE the comma, inside the open brace, is just as live, and needs no closer:
          // split, `^x\{a|$` matches every command through its `$` branch; read whole, the
          // `$,^b\}$` branch is dead and only `x{a...` matches.
          else if (hasUnnestedAlternation(raw, braceBodyStart, i)) alternationBraces.push(braceSpan(i, false));
        }
        // The escaped brace stays in the entry before this comma; nothing later can close it.
        if (braceStart >= 0 && braceHasComma) unclosedBraces.push(braceSpan(i, false));
        braceStart = -1;
        braceHasComma = false;
      } else {
        braceHasComma ||= braceStart >= 0;
      }
      topLevelCommas.push(i);
      entries.push(raw.slice(start, i));
      start = i + 1;
    }
  }
  entries.push(raw.slice(start));
  if (braceStart >= 0 && braceHasComma) unclosedBraces.push(braceSpan(undefined, false));
  // A split renumbers capture groups and turns a forward reference into an octal escape, so a
  // backreference ANYWHERE in the one-entry reading of a brace span -- from the delimiter before
  // the opener to the one after its end, not only between the braces (`\2x\{(c),\}(b)\1`) -- can
  // make the split deny less than that reading. Flagged when the split changes the group it names
  // (backreferenceCrossesSplit); a reference that stays with its own group in its own piece, such
  // as `(x)\1\{1,2\}`, is not. The caller refuses a flagged span under a blacklist.
  //
  // Spans whose regions overlap are CHAINED by a comma inside a span -- in `(a)\{1,2\}x\{3,4\}|\1`
  // the second span's region starts after the first span's comma, so checked alone it never sees
  // `(a)` and resolves `\1` to no group on both readings. Overlapping regions are therefore merged
  // into one (a connected component) and checked once, over all of its cuts. A plain delimiter
  // between two spans (`(a)\1\{1,2\},(b)\1\{3,4\}`) ends one region at that comma and starts the next
  // just past it, so those do not overlap and stay separate.
  const backreferenceBraces: BraceSpan[] = [];
  const regions = [...ambiguousBraces, ...unclosedBraces, ...alternationBraces, ...cutBraces]
    .map((span) => {
      const before = topLevelCommas.filter((p) => p < span.start);
      const from = before.length > 0 ? (before[before.length - 1] as number) + 1 : 0;
      const to = topLevelCommas.find((p) => p >= span.end) ?? raw.length;
      return { from, to, spans: [span] };
    })
    .sort((a, b) => a.from - b.from);
  const merged: typeof regions = [];
  for (const region of regions) {
    const last = merged[merged.length - 1];
    if (last && region.from < last.to) {
      last.to = Math.max(last.to, region.to);
      last.spans.push(...region.spans);
    } else merged.push({ ...region, spans: [...region.spans] });
  }
  for (const { from, to, spans } of merged) {
    const cuts = topLevelCommas.filter((p) => p >= from && p < to);
    if (!backreferenceCrossesSplit(raw, from, to, cuts)) continue;
    // Spans sharing an opener differ only in how far they reach; report each opener once.
    const reported = new Set<number>();
    for (const span of spans) {
      if (reported.has(span.start)) continue;
      reported.add(span.start);
      backreferenceBraces.push(span);
    }
  }
  for (const span of classSpans) {
    // A class with no unescaped comma in it cannot have swallowed a delimiter.
    if (!span.hasComma) continue;
    const anotherEntryFollows = topLevelCommas.some((p) => p > span.end);
    if (span.heuristic || anotherEntryFollows) {
      ambiguousClasses.push(raw.slice(span.start, span.end + 1));
    }
  }
  return { entries, ambiguousClasses, ambiguousBraces, unclosedBraces, alternationBraces, backreferenceBraces };
}

// A raw line terminator (CR, LF, VT, FF, NEL, U+2028, U+2029) in a pattern entry. See parsePatterns.
const RAW_LINE_BREAK = /[\r\n\v\f\u0085\u2028\u2029]/;

/**
 * Drop the first line break of the entry's trailing whitespace run, and everything after it:
 * what `/[break]\s*$/` removes, in linear time. That regex is retried from every break in the
 * entry, so an entry holding 100k breaks cost ~16 s on every enforcePolicy call. NEL is a break
 * but not `\s`, so it can only be the first character of the removed run.
 */
function stripTrailingLineBreak(entry: string): string {
  let start = entry.length;
  while (start > 0 && /\s/.test(entry[start - 1])) start--;
  if (start > 0 && entry[start - 1] === "\u0085") return entry.slice(0, start - 1);
  for (let i = start; i < entry.length; i++) {
    if (RAW_LINE_BREAK.test(entry[i])) return entry.slice(0, i);
  }
  return entry;
}

/** "escaped" when a top-level `\{` / `\}` is one end of the span, else "literal" (`[{]`, `[}]`, `}`). */
function braceKind(span: BraceSpan): string {
  return span.literal ? "literal" : "escaped";
}

/** Extra advice for a class-form brace span, whose comma is as likely a separator as literal. */
const CLASS_BRACE_SEPARATE_ADVICE =
  "if the entries are separate, put the closing-brace entry first or merge them into one class such as [{}]";

/**
 * Compile one env var's comma-separated pattern list.
 *
 * FAIL-CLOSED CONTRACT. If the var is set to something non-empty and ANY entry fails to
 * compile, or it declares no entry at all, this throws and every gated call is refused.
 *
 * Why every entry and not just "at least one": a dropped deny entry silently stops blocking
 * what the operator listed, and a dropped allow entry means the policy being enforced is not
 * the one that was written. A security control that erodes on a typo is worse than no
 * control, because the operator believes it is running. An empty list is also
 * indistinguishable from "this var was never set", which enforcePolicy reads as "no policy
 * configured, allow through".
 */
function parsePatterns(raw: string | undefined, envVarName: string): RegExp[] {
  if (!raw) return [];
  const patterns: RegExp[] = [];
  const malformed: string[] = [];
  const { entries, ambiguousClasses, ambiguousBraces, unclosedBraces, alternationBraces, backreferenceBraces } =
    splitPatternList(raw);
  for (const p of entries) {
    // Trim LEADING whitespace only -- handles the "^ls, ^df" comma-then-space style
    // without silently stripping a significant trailing space. Patterns like "^rm "
    // (blocks `rm foo` but not `rmdir`) rely on the trailing space being preserved.
    //
    // A line break at the END of an entry is stripped, with any blanks after it: a CRLF .env file
    // or a YAML block scalar (`value: |`) leaves one there, and kept it is a literal the pattern
    // then requires, so the entry silently stops matching -- a blacklist deny that turns itself
    // off. Blanks BEFORE the break stay, so `^rm \r\n` is still `^rm `. Dropping a trailing
    // literal can only widen what the pattern matches.
    const cleaned = stripTrailingLineBreak(p.replace(/^\s+/, ""));
    if (!cleaned) continue;
    // A raw line break left INSIDE an entry means a newline-separated list (`^rm \n^reboot`), which
    // compiles as one pattern needing a literal newline and denies nothing. Refused: the separator
    // is a comma. An escaped `\n` (backslash, n) is regex syntax and is not affected.
    if (RAW_LINE_BREAK.test(cleaned)) {
      malformed.push(
        `${JSON.stringify(cleaned)} (contains a line break: entries are separated by commas, not newlines,` +
          " so this would be one pattern that only matches a command containing that line break)",
      );
      continue;
    }
    try {
      const re = new RegExp(cleaned);
      if (hasLooseQuantifier(re.source)) malformed.push(`"${cleaned}" (${LOOSE_QUANTIFIER_NOTE})`);
      else patterns.push(re);
    } catch (err) {
      malformed.push(`"${cleaned}" (${err instanceof Error ? err.message : String(err)})`);
    }
  }
  for (const cls of ambiguousClasses) {
    malformed.push(
      `"${cls}" (ambiguous character class: its comma may be separating entries after a "[" that was never closed.` +
        ' If that "[" is a typo, close it or escape it as \\[. If the comma is meant literally, write it as \\,)',
    );
  }
  // Whitelist only, every brace span: there the split's live tail ALLOWS more than was meant.
  // Under a blacklist each half of the split is a deny of its own, so the split denies at least
  // what the one-entry reading would -- except across a backreference, which is refused below --
  // while refusing would block every command (`[{],[}]`, a "deny any brace" list, worked before
  // brace tracking). `a\{1,2` is pinned as accepted there (tools-hardening.test.ts). There is no
  // warning channel here, so the split is accepted silently.
  if (envVarName === "SSH_MCP_COMMAND_WHITELIST") {
    for (const braces of ambiguousBraces) {
      malformed.push(
        `"${braces.text}" (ambiguous ${braceKind(braces)} braces: the comma between them separates entries, so this` +
          " is split into two patterns rather than one literal-brace pattern. If the comma is meant literally," +
          ` write it as \\,${braces.openerEscaped ? "" : `; ${CLASS_BRACE_SEPARATE_ADVICE}`})`,
      );
    }
    for (const brace of unclosedBraces) {
      malformed.push(
        `"${brace.text}" (unclosed ${braceKind(brace)} brace: the comma after it separates entries, so the text after` +
          " the comma is a whitelist pattern of its own. If the comma is meant literally, write it as \\,;" +
          " if the next entry is separate, anchor it with ^)",
      );
    }
    for (const braces of alternationBraces) {
      malformed.push(
        `"${braces.text}" (ambiguous ${braceKind(braces)} braces: the comma between them is split as a delimiter, but` +
          ' read as one pattern a "|" branch could still match, so the two readings allow different commands.' +
          " If the comma is meant literally, write it as \\,; if the entries are separate, close the" +
          ` ${braceKind(braces)} brace before the comma)`,
      );
    }
  } else {
    // Blacklist: a split renumbers capture groups, so `\{\2(a),(b)\1\}` -- one pattern denying
    // `{a,ba}` -- splits into two halves that both miss it. Only a split that changes the group a
    // reference names is refused: `(x)\1\{1,2\}` keeps `\1` with its group and is accepted. (A
    // whitelist refuses every ambiguous span, backreference or not; a span an anchored comma cut
    // is refused only here.)
    for (const braces of backreferenceBraces) {
      malformed.push(
        `"${braces.text}" (${braceKind(braces)} braces with a backreference: the comma here is split as a` +
          " delimiter, which renumbers the capture groups that \\1-\\9 / \\k<name> refer to, so the split" +
          " patterns can miss a command the one-pattern reading denies. If the comma is meant literally," +
          " write it as \\,; if the entries are separate, close the brace before the comma)",
      );
    }
  }

  // Every path out of a var the operator SET must be one of: usable patterns, or a
  // refusal. A blank value ("   ", ",,") used to read as "unset" here while
  // isPolicyConfigured read it as set -- policy then vanished on a stray keystroke
  // while the operator was told one was running, which is the fail-open the
  // malformed-entry guard exists to prevent.
  if (malformed.length > 0 || patterns.length === 0) {
    const detail =
      malformed.length > 0
        ? `Malformed pattern(s): ${malformed.join(", ")}.`
        : raw.trim() === ""
          ? `The value ${JSON.stringify(raw)} is whitespace only, so it declares no patterns.`
          : `The value ${JSON.stringify(raw)} contains only separators, so it declares no patterns.`;
    throw new Error(
      `Command blocked -- ssh-mcp command policy is MISCONFIGURED: ${envVarName} could not be fully compiled,` +
        " so every ssh_exec / ssh_multi_exec call is refused until it is fixed (failing closed: a policy with" +
        ` a broken entry is not the policy you wrote). ${detail} Each comma-separated entry must be a valid` +
        " JavaScript regex. A comma inside [...], in a {m,n} quantifier, or escaped as \\, belongs to the" +
        " pattern; any other comma separates entries, so a literal comma inside a group must be written" +
        " \\, or [,]. Fix or unset the variable to restore service.",
    );
  }

  return patterns;
}

/** Read the opt-out strictly: a value we cannot interpret must not change enforcement silently. */
function shellSyntaxAllowed(): boolean {
  const raw = process.env[ALLOW_SHELL_SYNTAX_VAR] ?? "";
  const value = raw.trim().toLowerCase();
  if (value === "1" || value === "true") return true;
  if (value === "" || value === "0" || value === "false") return false;
  throw new Error(
    `Command blocked -- ssh-mcp command policy is MISCONFIGURED: ${ALLOW_SHELL_SYNTAX_VAR} is set to` +
      ` ${JSON.stringify(raw)}, which is not a recognized value. Set it to 1 or true to opt out of the` +
      " whitelist shell-syntax check, or to 0, false or nothing to keep the check.",
  );
}

/**
 * Extra checks on a command that already matched the whitelist. A pattern like `^ls( |$)`
 * says nothing about the rest of the line, so without this `ls ; reboot` and `ls $(reboot)`
 * pass, and `LD_PRELOAD=/tmp/x.so ls` passes any pattern loose enough to accept it. This
 * narrows what a match can mean; it does not make the match safe, because an allowed program
 * may still run things on its own.
 */
function checkWhitelistedShape(command: string, context: PolicyContext): void {
  const optOut =
    `If this deployment really needs it, an administrator can set ${ALLOW_SHELL_SYNTAX_VAR}=1, which` +
    " returns to pattern-only matching and makes each pattern responsible for the entire command string.";

  if (startsWithAssignment(command)) {
    const fix = context.envPrefixApplied
      ? "Remove the `env` parameter from this call."
      : "Remove the assignment and run the command on its own.";
    throw new Error(
      "Command blocked: SSH_MCP_COMMAND_WHITELIST is active and the command starts with an environment" +
        ` variable assignment, which can change what an allowed command runs (LD_PRELOAD, PATH and similar). ${fix} ${optOut}`,
    );
  }

  const control = SHELL_CONTROL_SYNTAX.exec(command);
  if (control) {
    // Name an invisible character by its code point. JSON escapes the C0 controls but would put
    // NEL and U+2028/9 into the message raw, so those are shown by code point alone.
    const found = control[0];
    const code = found.charCodeAt(0);
    const codePoint = `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;
    const shown =
      found.length !== 1 || (code >= 0x20 && code <= 0x7e)
        ? JSON.stringify(found)
        : code < 0x20
          ? `${JSON.stringify(found)}, ${codePoint}`
          : codePoint;
    throw new Error(
      "Command blocked: SSH_MCP_COMMAND_WHITELIST is active and the command contains shell control syntax" +
        ` (${shown}), which can run something the matched pattern never names. Quoting does` +
        " not exempt it, because the remote shell's quoting rules are not known here. Run one plain command" +
        " without ; & | ` $( ${ $[ @{ ( ) < > or a line break (CR, LF, VT, FF, NEL, U+2028, U+2029)," +
        " and split a pipeline into separate calls." +
        ` ${optOut}`,
    );
  }
}

export interface PolicyContext {
  /**
   * True when `command` carries an env-var prefix (`KEY='value' ...`) built from the
   * ssh_exec / ssh_multi_exec `env` parameter. Enforcement is identical either way -- this
   * only tailors a whitelist rejection, so an operator whose previously working
   * `^`-anchored pattern just started failing can see why and what to change.
   */
  envPrefixApplied?: boolean;
}

/**
 * Check a command against the env-configured policy. Throws if blocked.
 *
 * Called from MCP tool handlers (ssh_exec, ssh_multi_exec) -- not from `exec()` itself,
 * so library consumers using the programmatic API don't get policy enforcement (they're
 * outside the MCP trust boundary and write their own gating).
 *
 * See the SCOPE LIMIT block at the top of this file: the SFTP mutation tools are not
 * routed through here at all.
 */
export function enforcePolicy(command: string, context: PolicyContext = {}): void {
  // Compile BOTH lists before testing either. parsePatterns throws on a set-but-uncompilable
  // var (see its contract), and a misconfiguration is the more useful thing to report: an
  // operator whose blacklist is broken should hear that, not "does not match the whitelist".
  const whitelist = parsePatterns(process.env.SSH_MCP_COMMAND_WHITELIST, "SSH_MCP_COMMAND_WHITELIST");
  const blacklist = parsePatterns(process.env.SSH_MCP_COMMAND_BLACKLIST, "SSH_MCP_COMMAND_BLACKLIST");

  // Read the opt-out whenever ANY policy is configured, not only under a whitelist. It has no
  // effect without a whitelist, but a value the server cannot interpret is a misconfiguration
  // the operator needs to hear: reading it inside the whitelist branch alone let
  // SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX=garbage sit silently accepted under a blacklist-only
  // config, and even after the whitelist was removed, so the setting meant to control
  // enforcement silently stopped meaning anything. With no policy at all it stays inert.
  const allowShellSyntax = whitelist.length > 0 || blacklist.length > 0 ? shellSyntaxAllowed() : false;

  if (whitelist.length > 0) {
    if (!whitelist.some((r) => r.test(command))) {
      let message = `Command blocked: does not match any pattern in SSH_MCP_COMMAND_WHITELIST. Configured patterns: ${whitelist.map((r) => r.source).join(", ")}`;
      if (context.envPrefixApplied) {
        // Policy is checked against the env-PREFIXED string, so `^ls` rejects `ls` as soon as
        // any env var is passed. The suggested pattern names the variable and pins the whole
        // line on purpose: the opt-out it needs also turns off the shell-syntax check, and a
        // generic NAME= pattern would admit LD_PRELOAD and PATH. The value group accepts
        // shellQuote's close-escape-reopen form (`O'Brien` -> `'O'\''Brien'`).
        message +=
          ". NOTE: an `env` prefix was applied, and policy is checked against the PREFIXED command" +
          " -- the string starts with the first `KEY='value'` assignment, not the command verb," +
          " so a `^`-anchored pattern that matches without `env` stops matching with it." +
          " Under a whitelist the fix is normally to remove `env` from the call: assignments are refused" +
          " by default because they can change what an allowed command runs. To permit one specific" +
          ` variable, an administrator must set ${ALLOW_SHELL_SYNTAX_VAR}=1 and add a pattern that names it` +
          " and spells out the whole command, e.g." +
          " `^FOO='(?:[^']|'\\\\'')*' ls( [A-Za-z0-9_./:=@%+-]+)*$`." +
          " That opt-out also disables the shell-syntax check, so every whitelist pattern must then be" +
          " anchored at both ends. Do not use a generic variable-name pattern: it would admit LD_PRELOAD" +
          " and PATH.";
      }
      throw new Error(message);
    }
    if (!allowShellSyntax) checkWhitelistedShape(command, context);
  }

  // A blacklist is tested against the command as given AND against the shapes a shell would also
  // run it as: with leading blanks stripped (`  rm -rf /x` runs `rm`), and each line on its own,
  // left-trimmed, since a line break (LINE_BREAK) ends one command and starts the next
  // (`ls\nrm -rf /x`). Otherwise a `^`-anchored deny such as `^rm ` is evaded by indenting.
  // Only a blacklist: a whitelist must match the command as given, and its shell-syntax check
  // already refuses any line break. Testing extra strings can only deny more. An empty trimmed
  // copy is skipped, as an empty line is: an all-blank command is tested only as given.
  //
  // Each of those is then also tested with a leading run of assignments and reserved words
  // stripped (LEADING_COMMAND_PREFIX), because the shell still runs the word after them: the `env`
  // parameter's `A='1' ` prefix, or the caller's own `FOO=1 rm x` / `time rm x`, would otherwise
  // move the verb off a `^rm ` anchor. And every candidate is tested once more with each tab read
  // as a space, since sh splits words on both: `rm<TAB>-rf /` meets `^rm `.
  const base = new Set([command]);
  const leftTrimmed = command.replace(LEADING_BLANKS, "");
  if (leftTrimmed) base.add(leftTrimmed);
  if (LINE_BREAK.test(command)) {
    for (const line of command.split(LINE_BREAK)) {
      const trimmed = line.replace(LEADING_BLANKS, "");
      if (trimmed) base.add(trimmed);
    }
  }
  const candidates = new Set<string>();
  for (const candidate of base) {
    candidates.add(candidate);
    const unprefixed = candidate.replace(LEADING_BLANKS, "").replace(LEADING_COMMAND_PREFIX, "");
    if (unprefixed) candidates.add(unprefixed);
  }
  for (const candidate of [...candidates]) {
    if (candidate.includes("\t")) candidates.add(candidate.replace(/\t/g, " "));
  }
  for (const pattern of blacklist) {
    if ([...candidates].some((candidate) => pattern.test(candidate))) {
      throw new Error(`Command blocked by SSH_MCP_COMMAND_BLACKLIST: pattern "${pattern.source}"`);
    }
  }
}

/** Returns true if any policy is currently configured. Exported for library consumers and tests; tool descriptions use static "if configured" text instead.
 *
 * Tests the RAW value, not its trim: a var that is set to whitespace used to report
 * "configured" while enforcePolicy read the same whitespace as unset and allowed
 * everything through. enforcePolicy now fails closed on a blank value, so "set" and
 * "configured" must agree. */
export function isPolicyConfigured(): boolean {
  return Boolean(process.env.SSH_MCP_COMMAND_WHITELIST || process.env.SSH_MCP_COMMAND_BLACKLIST);
}
