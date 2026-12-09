import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { enforcePolicy } from "../policy.js";

// Hardening of the pattern list and of the extra strings a blacklist is tested against.
describe("enforcePolicy hardening", () => {
  beforeEach(() => {
    vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "");
    vi.stubEnv("SSH_MCP_COMMAND_ALLOW_SHELL_SYNTAX", "");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  describe("a line break at the end of an entry (CRLF .env file, YAML block scalar)", () => {
    it.each([
      ["^rm ,^reboot\n", "reboot"],
      ["^rm ,^reboot\r\n", "reboot"],
      ["^rm ,^reboot\r", "reboot"],
      ["^rm \r", "rm -rf /"],
      ["^rm \r\n,^reboot", "rm -rf /"],
      ["^rm ,^reboot\n  ", "reboot"],
      ["^rm ,^reboot\u2028", "reboot"],
    ])("does not turn a blacklist entry off: %j still denies %j", (value, command) => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
      expect(() => enforcePolicy(command)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("keeps the significant trailing space before the line break", () => {
      // `^rm \r\n` is `^rm `, which blocks `rm x` but not `rmdir x`.
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm \r\n");
      expect(() => enforcePolicy("rm x")).toThrow(/SSH_MCP_COMMAND_BLACKLIST/);
      expect(() => enforcePolicy("rmdir x")).not.toThrow();
    });

    it("means the same thing in a whitelist", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "^ls$,^uptime$\r\n");
      expect(() => enforcePolicy("uptime")).not.toThrow();
      expect(() => enforcePolicy("id")).toThrow(/does not match any pattern/);
    });

    it("refuses a line break INSIDE an entry: newline-separated lists are not a format", () => {
      // `^rm \n^reboot` compiles as one pattern needing a literal newline, so neither deny would apply.
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm \n^reboot");
      expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_BLACKLIST.*line break/s);
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "");
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "^ls$\r\n^df$");
      expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_WHITELIST.*line break/s);
    });

    it("strips the trailing break in linear time, even with a long run of breaks inside the entry", () => {
      // `[break]\s*$` retried from every break in the entry: 100k breaks took ~16 s per call.
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", `^rm${"\n".repeat(100_000)}x`);
      const start = performance.now();
      expect(() => enforcePolicy("ls")).toThrow(/MISCONFIGURED: SSH_MCP_COMMAND_BLACKLIST.*line break/s);
      expect(performance.now() - start).toBeLessThan(1500);
    });

    it.each([
      ["^reboot\u0085", "reboot"],
      ["^reboot\u0085 \n ", "reboot"],
      ["^reboot\v\f", "reboot"],
      ["^reboot \t\r\n\t", "reboot \t-f"],
    ])("strips the whole trailing break run from %j", (value, command) => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", value);
      expect(() => enforcePolicy(command)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("an escaped \\n (backslash, n) is regex syntax, not a raw line break, and is untouched", () => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm\\n");
      expect(() => enforcePolicy("ls")).not.toThrow();
    });
  });

  describe("blacklist: leading assignments and reserved prefix words", () => {
    it.each([
      "A='1' rm -rf /data",
      'A=1 B="x y" rm -rf /data',
      "X='a'\\''b' rm -rf /data",
      "  FOO=bar rm -rf /data",
      "ls\nFOO=1 rm -rf /data",
      "! rm -rf /data",
      "time rm -rf /data",
      "time -p rm -rf /data",
      "time -- rm -rf /data",
      "time -p -- rm -rf /data",
      "! time -- FOO=1 rm -rf /data",
      "! LD_PRELOAD=x rm -rf /data",
    ])("^rm denies %j", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ");
      expect(() => enforcePolicy(command)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("still allows what the deny does not name", () => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ");
      for (const command of ["A=1 ls", "time ls", "! grep rm x", "FOO='rm -rf' ls"]) {
        expect(() => enforcePolicy(command)).not.toThrow();
      }
    });

    it("a whitelist still matches the command as given, prefix included", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "^ls$");
      expect(() => enforcePolicy("time ls")).toThrow(/does not match any pattern/);
    });
  });

  describe("blacklist: a tab separates words the way a space does", () => {
    it.each(["rm\t-rf /", "rm\t\t-rf /", "  rm\t-rf /", "A=1\trm\t-rf /"])("^rm denies %j", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ,^dd if=");
      expect(() => enforcePolicy(command)).toThrow(/Command blocked by SSH_MCP_COMMAND_BLACKLIST/);
    });

    it("^dd if= denies a tab-separated dd", () => {
      vi.stubEnv("SSH_MCP_COMMAND_BLACKLIST", "^rm ,^dd if=");
      expect(() => enforcePolicy("dd\tif=/dev/zero of=/dev/sda")).toThrow(/SSH_MCP_COMMAND_BLACKLIST/);
    });
  });

  describe("whitelist: the assignment check sees through reserved prefix words", () => {
    it.each([
      "! LD_PRELOAD=/tmp/x.so ls",
      "time LD_PRELOAD=/tmp/x.so ls",
      "time -p LD_PRELOAD=/tmp/x.so ls",
      "time -- LD_PRELOAD=/tmp/x.so ls",
      "time -p -- LD_PRELOAD=/tmp/x.so ls",
      "! time -- PATH=/tmp ls",
      "coproc LD_PRELOAD=/tmp/x.so ls",
      "! time PATH=/tmp ls",
      "time env LD_PRELOAD=/tmp/x.so ls",
    ])("an unanchored whitelist refuses %j", (command) => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "ls( -[a-z]+)*$");
      expect(() => enforcePolicy(command)).toThrow(/variable assignment/);
    });

    it("a prefix word with no assignment after it is not an assignment", () => {
      vi.stubEnv("SSH_MCP_COMMAND_WHITELIST", "ls( -[a-z]+)*$");
      for (const command of ["time ls", "time -- ls", "! ls -la", "timer ls"]) {
        expect(() => enforcePolicy(command)).not.toThrow();
      }
    });
  });
});
