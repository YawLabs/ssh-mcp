import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { enforcePolicy } from "../policy.js";

// The words a shell lets stand BEFORE a leading assignment or the command word, and still
// applies the assignment / runs the command: bash's reserved words (`!`, `time`, `coproc`) and
// the builtins that run their operands as a command (`eval`, `exec`, `command`, `builtin`), plus
// `env`. Every row here is paired with a real-shell probe below, so a row cannot claim a bypass
// the shell does not actually have. Measured 2026-12 with GNU bash 5.3.20 (Git Bash) and dash.

const UNANCHORED_WHITELIST = "ls( -[a-z]+)*$";
const ASSIGN = "LD_PRELOAD=/tmp/x.so ls";

// [prefix, shell-probe override]. The prefix stands in front of `LD_PRELOAD=/tmp/x.so ls` for the
// policy check and in front of `FOO=hit printenv FOO` for the real-bash probe.
const ASSIGNMENT_PREFIXES = [
  "eval",
  "eval --",
  "builtin eval",
  "command eval",
  "time eval",
  "! eval",
  "eval time",
  "eval !",
  "'eval'",
  '"eval"',
  "e\\val",
  "$'eval'",
  "exec env",
  "exec -a x env",
  "exec -l env",
  "command env",
  "command -p env",
  "command -- env",
  "\\env",
  "'env'",
] as const;

// Commands that are not an assignment to the shell at all, but whose leading quote run leaves an
// assignment for `eval` to re-parse: `eval ' X=1' ls` joins to ` X=1 ls`.
const EVAL_QUOTED = [
  `eval ' LD_PRELOAD=/tmp/x.so' ls`,
  `eval "LD_PRELOAD=/tmp/x.so" ls`,
  `eval 'LD_PRELOAD=/tmp/x.so' ls`,
  `eval \\ LD_PRELOAD=/tmp/x.so ls`,
] as const;

// A leading word the shell EXPANDS before it runs: brace expansion, a glob (matched against files
// in the remote cwd, which the ungated SFTP tools can plant), or a parameter. Its result is not
// knowable here, and it may be `eval` / `env` or, under a re-parse, the assignment itself. Each
// row: [policy command, real-bash probe that prints `hit`, env for the probe]. The probes run in a
// directory holding files named `eval` and `FOO=hit`.
const EXPANSION_ROWS: ReadonlyArray<readonly [string, string, Record<string, string>?]> = [
  ["{eval,} LD_PRELOAD=/tmp/x.so ls", "{eval,} FOO=hit printenv FOO"],
  ["{,eval} LD_PRELOAD=/tmp/x.so ls", "{,eval} FOO=hit printenv FOO"],
  ["command {eval,} LD_PRELOAD=/tmp/x.so ls", "command {eval,} FOO=hit printenv FOO"],
  ["{env,} LD_PRELOAD=/tmp/x.so ls", "{env,} FOO=hit printenv FOO"],
  ["eval {LD_PRELOAD=/tmp/x.so,} ls", "eval {FOO=hit,} printenv FOO"],
  ["eval LD_PRELO{A,}D=/tmp/x.so ls", "eval FO{O,}=hit printenv FOO"],
  ["ev?l LD_PRELOAD=/tmp/x.so ls", "ev?l FOO=hit printenv FOO"],
  ["ev[a]l LD_PRELOAD=/tmp/x.so ls", "ev[a]l FOO=hit printenv FOO"],
  ["ev*l LD_PRELOAD=/tmp/x.so ls", "ev*l FOO=hit printenv FOO"],
  ["eval LD_PRELOAD?x ls", "eval FOO?hit printenv FOO"],
  ["eval LD*x ls", "eval FO*hit printenv FOO"],
  ["eval LD_PRELOAD[=]x ls", "eval FOO[=]hit printenv FOO"],
  ["eval $X ls", "eval $X printenv FOO", { X: "FOO=hit" }],
  ['eval "$X" ls', 'eval "$X" printenv FOO', { X: "FOO=hit" }],
  ["$E $X ls", "$E $X printenv FOO", { E: "eval", X: "FOO=hit" }],
];

// The argument an option of a prefix word takes -- `exec -a NAME` -- is a word the shell expands
// like any other, and an expansion can split it into several: `exec -a {N,env,FOO=hit} printenv
// FOO` runs as `exec -a N env FOO=hit printenv FOO`. So the walk checks that argument the way it
// checks a leading word, instead of skipping it unread. Each row: [policy command, real-bash probe
// that prints `hit`, env for the probe]. The probes run in a directory holding files named `a`,
// `env` and `foo=hit` (sorted the same in every locale), for the glob row.
const OPTION_ARGUMENT_ROWS: ReadonlyArray<readonly [string, string, Record<string, string>?]> = [
  ["exec -a {N,env,LD_PRELOAD=/tmp/x.so} ls", "exec -a {N,env,foo=hit} printenv foo"],
  ["exec -la {N,env,LD_PRELOAD=/tmp/x.so} ls", "exec -la {N,env,foo=hit} printenv foo"],
  // `-c` empties the environment, PATH included, so the probe names both programs by path.
  ["exec -ca {N,/usr/bin/env,LD_PRELOAD=/tmp/x.so} ls", "exec -ca {N,/usr/bin/env,foo=hit} /usr/bin/printenv foo"],
  ["exec -cl -a {N,env,LD_PRELOAD=/tmp/x.so} ls", "exec -cl -a {N,/usr/bin/env,foo=hit} /usr/bin/printenv foo"],
  ["command exec -a {N,env,LD_PRELOAD=/tmp/x.so} ls", "command exec -a {N,env,foo=hit} printenv foo"],
  ["exec -a $Q ls", "exec -a $Q printenv foo", { Q: "N env foo=hit" }],
  ["exec -a [aef]* ls", "exec -a [aef]* printenv foo"],
  // `-aN` carries its argument in the same word, so the NEXT word is the command, not a NAME:
  // skipping it hid `env` and let its `--split-string` option through as a prefix-word option.
  ["exec -aN env --split-string=LD_PRELOAD=/tmp/x.so\\ ls", "exec -aN env --split-string=foo=hit\\ printenv\\ foo"],
  // An option word after an UNKNOWN word: if that word becomes `env`, its `-S` / `--split-string`
  // carries the assignment inside the option word itself. No prefix-word option holds `=`.
  ["$E --split-string=LD_PRELOAD=/tmp/x.so\\ ls", "$E --split-string=foo=hit\\ printenv\\ foo", { E: "env" }],
  ["$E -SLD_PRELOAD=/tmp/x.so\\ ls", "$E -Sfoo=hit\\ printenv\\ foo", { E: "env" }],
  ["{env,} --split-string=LD_PRELOAD=/tmp/x.so\\ ls", "{env,} --split-string=foo=hit\\ printenv\\ foo"],
];

// Where the walk's blank-split words are not the shell's words, or an UNKNOWN word hides an option
// that takes the next word as its argument. Each row is both the policy command (under
// SPLIT_WHITELIST, which matches every one, so only the assignment check can refuse it) and the
// real-bash probe that prints `hit`.
// - a quoted or escaped argument holding a blank: `exec -a 'N foo'` is ONE shell word, but the
//   walk saw `'N` as the NAME and `foo'` as the command word, and stopped there;
// - an option spelled with `$` or quotes (`$'-a'`): an unknown word that is really exec's `-a`,
//   so the plain word after it is the NAME, not the command word;
// - an unknown word that becomes `env` / `env -u` / `exec -a`, followed by a word that is that
//   option's argument (`{env,} -u ls ...`, `{env,-u} [ ...`, `{exec,-a} N env ...`).
const SPLIT_WHITELIST = "(ls|printenv)( -[a-zA-Z]+| [A-Z]+)*$";
const SPLIT_WORD_ROWS = [
  "exec -a 'N foo' env FOO=hit printenv FOO",
  'exec -a "N foo" env FOO=hit printenv FOO',
  "exec -a N\\ foo env FOO=hit printenv FOO",
  "exec -a'N foo' env FOO=hit printenv FOO",
  'exec -a"N foo" env FOO=hit printenv FOO',
  `eval exec -a "'N" "foo'" env FOO=hit printenv FOO`,
  `eval exec "-a'N" "foo'" env FOO=hit printenv FOO`,
  "exec $'-a' N env FOO=hit printenv FOO",
  "exec -$'a' N env FOO=hit printenv FOO",
  `exec "-"$'a' N env FOO=hit printenv FOO`,
  "command exec $'-a' N env FOO=hit printenv FOO",
  // `-c` empties the environment, so env names printenv by path.
  "exec -c$'a' N env FOO=hit /usr/bin/printenv FOO",
  'exec "-a" N env FOO=hit printenv FOO',
  "{env,} -u ls FOO=hit printenv FOO",
  "{env,} -C / FOO=hit printenv FOO",
  "{env,} --unset ls FOO=hit printenv FOO",
  "{env,-u} ls FOO=hit printenv FOO",
  "{env,-u} [ FOO=hit printenv FOO",
  "{exec,-a} N env FOO=hit printenv FOO",
  "{exec,-a} 'N foo' env FOO=hit printenv FOO",
  "{exec,-a} -- env FOO=hit printenv FOO",
  "exec -a -a env -u ls FOO=hit printenv FOO",
  "exec -a -- env FOO=hit printenv FOO",
] as const;

// The same options with a plain argument: one word that cannot split, so nothing is hidden.
const PLAIN_OPTION_ARGUMENTS = [
  "exec -a N ls",
  "exec -aN ls",
  "exec -ca N ls",
  "exec -la N -- ls",
  "exec -cl -a N -- ls",
  "command exec -a N ls",
] as const;

const COMMAND_PREFIXES = [
  "eval",
  "eval --",
  "exec",
  "exec -a x",
  "exec -cl",
  "exec -cl -a x --",
  "exec -ax",
  "exec -ca x",
  "exec -la x --",
  "command",
  "command -p",
  "command --",
  "command -p --",
  "builtin eval",
  "builtin exec",
  "builtin command",
  "env",
  "env --",
  "env FOO=1",
  "time command",
  "! exec",
  "time -p -- eval",
  "env -u FOO",
  "env -uFOO",
  "env --unset=FOO",
  "env -C /",
  "env --chdir=/",
  "env -v",
  "env -",
  "env -i -u FOO --",
  "env -iu FOO",
] as const;

function bashPath(): string | undefined {
  const probe = spawnSync("bash", ["-c", "printf ok"], { encoding: "utf8", timeout: 10_000 });
  return probe.status === 0 && probe.stdout === "ok" ? "bash" : undefined;
}
const BASH = bashPath();

function bash(script: string, opts: { cwd?: string; env?: Record<string, string> } = {}): string {
  const r = spawnSync(BASH as string, ["-c", script], {
    encoding: "utf8",
    timeout: 10_000,
    cwd: opts.cwd,
    env: { ...process.env, ...opts.env },
  });
  return (r.stdout ?? "").replace(/\r/g, "").trim();
}

describe("prefix words in front of a leading assignment or a denied command", () => {
  beforeEach(() => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX", "");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  describe("whitelist: the assignment check sees through them", () => {
    it.each(ASSIGNMENT_PREFIXES)("an unanchored whitelist refuses %j + an assignment", (prefix) => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      expect(() => enforcePolicy(`${prefix} ${ASSIGN}`)).toThrow(/variable assignment/);
    });

    it.each(EVAL_QUOTED)("an unanchored whitelist refuses %j (eval re-parses the quoted run)", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      expect(() => enforcePolicy(command)).toThrow(/variable assignment/);
    });

    it("an expansion in the leading run is unknown, so it fails closed", () => {
      // `$E` may expand to `eval` on the remote; what it expands to is not knowable here.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      expect(() => enforcePolicy(`$E ${ASSIGN}`)).toThrow(/variable assignment/);
    });

    it.each(EXPANSION_ROWS.map(([command]) => command))(
      "an unanchored whitelist refuses %j (an expansion is unknown)",
      (command) => {
        vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
        expect(() => enforcePolicy(command)).toThrow(/variable assignment/);
      },
    );

    it.each(OPTION_ARGUMENT_ROWS.map(([command]) => command))(
      "an unanchored whitelist refuses %j (an option argument is checked, not skipped)",
      (command) => {
        vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
        expect(() => enforcePolicy(command)).toThrow(/variable assignment/);
      },
    );

    it("an option argument holding `=` is refused, as a leading word holding one is", () => {
      // Not a bypass in bash (`exec -a X=1 ls` only names argv[0] `X=1`), but no legitimate
      // NAME needs it and a re-parse of it is unknown: fail closed, like `FOO{,}=x ls`.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      for (const command of [
        "exec -a X=1 ls",
        "exec -ca LD_PRELOAD=/tmp/x.so ls",
        "eval exec -a X=1 ls",
        "exec -aX=1 ls",
      ]) {
        expect(() => enforcePolicy(command), command).toThrow(/variable assignment/);
      }
    });

    it.each(SPLIT_WORD_ROWS)("a whitelist refuses %j (a split, quoted or hidden option argument)", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", SPLIT_WHITELIST);
      expect(() => enforcePolicy(command)).toThrow(/variable assignment/);
    });

    it("a quoted or escaped option argument is refused, even a balanced one", () => {
      // Quote-blind, as the rest of the walk is: shells disagree about where a quoted word ends
      // (fish reads `\'` inside single quotes as an escape), so no quoting is trusted to keep the
      // argument one word. A NAME never needs quoting.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      for (const command of [
        "exec -a 'my name' ls",
        'exec -a "N" ls',
        "exec -a N\\x ls",
        "exec -a'N' ls",
        "exec '-l' ls",
      ]) {
        expect(() => enforcePolicy(command), command).toThrow(/variable assignment/);
      }
    });

    it("an unknown word followed by a plain word and the end of the command is still allowed", () => {
      // The plain word may be the argument of an option the unknown word hides, so the walk goes
      // on past it; with nothing after it there is nothing left to hide.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", ".*");
      for (const command of ["$HOME/bin/tool ls", "$HOME/bin/tool -l x", "{a,b} -p ls", "$HOME/bin/tool x y z"]) {
        expect(() => enforcePolicy(command), command).not.toThrow();
      }
      for (const command of ["$HOME/bin/tool x FOO=1 ls", "$HOME/bin/tool -u x FOO=1 ls", "{a,b} x env ls"]) {
        expect(() => enforcePolicy(command), command).toThrow(/variable assignment/);
      }
    });

    it.each(PLAIN_OPTION_ARGUMENTS)("an unanchored whitelist still allows %j", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      expect(() => enforcePolicy(command)).not.toThrow();
    });

    it("`env -u NAME` is refused under a whitelist as any leading `env` is, and denied-word-stripped for a blacklist", () => {
      // startsWithAssignment refuses on the leading `env` itself, so it never walks env's own
      // options; the blacklist strip only ADDS a candidate, so a misread there cannot allow.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", ".*");
      expect(() => enforcePolicy("env -u FOO ls")).toThrow(/variable assignment/);
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "");
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ");
      expect(() => enforcePolicy("env -u FOO ls")).not.toThrow();
      expect(() => enforcePolicy("env -u {a,b} rm -rf /data")).toThrow(/SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("an expanding word holding `=` is refused even with nothing before it to re-parse it", () => {
      // Not a bypass in bash (a brace or glob is expanded AFTER assignments are recognised, so
      // `FOO{,}=x ls` runs a command named `FOO=x`), but other shells and future re-parse paths
      // are unknown, and a legitimate command does not start that way: fail closed.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      for (const command of ["FOO{,}=x ls", "{LD_PRELOAD=/tmp/x.so,} ls", "LD_PRELOAD*=x ls"]) {
        expect(() => enforcePolicy(command), command).toThrow(/variable assignment/);
      }
    });

    it("a bare `[` / `[[` is the test command, so an expansion after it is an argument", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", ".*");
      for (const command of ['[ "$X" = y ]', "[[ $X == y ]]", "[ -f a*b ]"]) {
        expect(() => enforcePolicy(command), command).not.toThrow();
      }
    });

    it("an expansion that cannot be re-parsed into an assignment is still allowed", () => {
      // Nothing before it can re-parse (no `eval`, no unknown word), and it holds no `=`, so the
      // most it can become is the command word or an `eval` / `env` with no assignment after it.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      for (const command of ["$HOME/bin/tool ls", "$E ls", "{a,b} ls", "[ -d /x ] ls", "[[ -d /x ]] ls"]) {
        expect(() => enforcePolicy(command), command).not.toThrow(/variable assignment/);
      }
    });

    it("a prefix word with no assignment after it is not an assignment", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", UNANCHORED_WHITELIST);
      for (const command of [
        "ls",
        "eval ls",
        "exec ls",
        "command ls",
        "command -v ls",
        "builtin eval ls -la",
        "time eval ls",
        "evaluate ls",
        "executable ls",
        "commander ls",
        "eval",
      ]) {
        expect(() => enforcePolicy(command), command).not.toThrow(/variable assignment/);
      }
    });

    it("a leading `env` / `export` followed by a blank is refused, as it always was", () => {
      // Parity with the old `^\s*(?:export|env)\s` anchor, found by differential fuzzing against
      // v1.0.1: walking words dropped the trailing blank and let `env ` through a `.*` whitelist.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", ".*");
      for (const command of ["env ", "env\t", "export ", "time env  ", "env FOO=1 ls"]) {
        expect(() => enforcePolicy(command), JSON.stringify(command)).toThrow(/variable assignment/);
      }
      expect(() => enforcePolicy("env")).not.toThrow();
    });

    it("a subscript with blanks inside it is one assignment word, as bash reads it", () => {
      // bash -c 'a[ 1 ]=3; echo ${a[1]}' prints 3. Also found by the v1.0.1 differential fuzz.
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", ".*");
      for (const command of ["A[ 1 ]=x ls", "time A[ 1 ]=x ls", "reboot[ X=1  A[1]=x "]) {
        expect(() => enforcePolicy(command), JSON.stringify(command)).toThrow(/variable assignment/);
      }
      expect(() => enforcePolicy("ls a[ b")).not.toThrow();
    });

    it("an argument that looks like an assignment after the command word is untouched", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "^dd if=[a-z/]+ of=[a-z/]+$");
      expect(() => enforcePolicy("dd if=/dev/zero of=/tmp/x")).not.toThrow();
    });
  });

  describe("blacklist: a denied command after them is still denied", () => {
    it.each(COMMAND_PREFIXES)("^rm denies %j + rm", (prefix) => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ");
      expect(() => enforcePolicy(`${prefix} rm -rf /data`)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("still allows what does not run the denied word", () => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ");
      for (const command of ["command -v rm x", "command -V rm x", "type rm x", "eval ls", "env", "exec"]) {
        expect(() => enforcePolicy(command), command).not.toThrow();
      }
    });
  });

  // The pins: each row above is a real bypass in a real shell. If a shell stops honouring one,
  // the row is dead weight and this says so; if a probe is added without a policy row, the
  // tables above are where it belongs.
  describe.skipIf(!BASH)("real bash honours every prefix the rows above name", () => {
    it.each(ASSIGNMENT_PREFIXES)("bash applies an assignment after %j", (prefix) => {
      expect(bash(`${prefix} FOO=hit printenv FOO`)).toBe("hit");
    });

    it.each(EVAL_QUOTED)("bash applies the assignment in %j", (command) => {
      expect(bash(command.replace("LD_PRELOAD=/tmp/x.so", "FOO=hit").replace(/ ls$/, " printenv FOO"))).toBe("hit");
    });

    it.each(COMMAND_PREFIXES)("bash runs the command word after %j", (prefix) => {
      expect(bash(`${prefix} /bin/echo RAN`)).toBe("RAN");
    });

    describe("in a cwd holding files named `eval` and `FOO=hit`", () => {
      let dir = "";
      beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "ssh-mcp-policy-glob-"));
        writeFileSync(join(dir, "eval"), "");
        writeFileSync(join(dir, "FOO=hit"), "");
      });
      afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
      });

      it.each(EXPANSION_ROWS.map(([, probe, env]) => ({ probe, env })))(
        "bash applies the assignment in $probe",
        ({ probe, env }) => {
          expect(bash(probe, { cwd: dir, env })).toBe("hit");
        },
      );
    });

    describe("in a cwd holding files named `a`, `env` and `foo=hit`", () => {
      let dir = "";
      beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "ssh-mcp-policy-optarg-"));
        for (const name of ["a", "env", "foo=hit"]) writeFileSync(join(dir, name), "");
      });
      afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
      });

      it.each(OPTION_ARGUMENT_ROWS.map(([, probe, env]) => ({ probe, env })))(
        "bash applies the assignment hidden in the option argument of $probe",
        ({ probe, env }) => {
          expect(bash(probe, { cwd: dir, env })).toBe("hit");
        },
      );

      it.each(PLAIN_OPTION_ARGUMENTS)("bash runs only the command word after the option argument in %j", (command) => {
        const probe = `foo=unset; export foo; ${command.replace(/ ls$/, " printenv foo")}`;
        expect(bash(probe, { cwd: dir })).not.toBe("hit");
        expect(bash(command.replace(/ ls$/, " /bin/echo RAN"), { cwd: dir })).toBe("RAN");
      });
    });

    describe("in an empty cwd", () => {
      let dir = "";
      beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "ssh-mcp-policy-split-"));
      });
      afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
      });

      it.each(SPLIT_WORD_ROWS)("bash applies the assignment in %j", (command) => {
        expect(bash(command, { cwd: dir })).toBe("hit");
      });
    });

    it("bash does NOT run the command word after `command -v` (so it is not stripped)", () => {
      expect(bash("command -v /bin/echo RAN")).not.toBe("RAN");
    });
  });
});

// bash splits words only on space, tab and newline: a Unicode blank (NBSP, EM SPACE, IDEOGRAPHIC
// SPACE) stays INSIDE a word. The prefix walk used to split on JS `\s`, so it read
// `exec -a N<NBSP>foo env ...` as `-a N`, then `foo` as the command word, while bash takes
// `N<NBSP>foo` as exec's -a argument and runs `env FOO=hit ...`.
describe("Unicode blanks do not split words in the prefix walk", () => {
  afterEach(() => vi.unstubAllEnvs());
  const WL = "(ls|printenv)( -[a-zA-Z]+| [A-Z]+)*$";
  it.each([
    ["00A0", "\u00a0"],
    ["2003", "\u2003"],
    ["3000", "\u3000"],
    ["202F", "\u202f"],
  ])("refuses exec -a N<U+%s>foo env FOO=... (whitelist)", (_code, blank) => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", WL);
    expect(() => enforcePolicy(`exec -a N${blank}foo env FOO=hit printenv FOO`)).toThrow();
  });
  it("still allows a Unicode blank inside an ordinary argument", () => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "^ls( |$)");
    expect(() => enforcePolicy("ls \u00a0x")).not.toThrow();
  });
  it.skipIf(!BASH)("real bash keeps N<NBSP>foo as one word and runs the env assignment", () => {
    expect(bash("exec -a N\u00a0foo env FOO=hit printenv FOO", { env: { LC_ALL: "C.UTF-8" } })).toBe("hit");
  });
});
