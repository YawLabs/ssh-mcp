import { describe, expect, it } from "vitest";
import { find, serviceStatus, shellQuote, tail } from "../ops.js";
import { type FakeExecScript, fakeExecClient } from "./helpers/fake-exec-client.js";

// Captures the command string passed to client.exec so tests can assert on it.
const capturingClient = fakeExecClient;

// A fake ssh2 Client whose exec() emits a configurable stdout/stderr/exit. This lets us
// test ops.ts error-surfacing without a real SSH connection.
const fakeClient = (script: FakeExecScript) => fakeExecClient(script).client;

describe("find input validation", () => {
  // These tests verify validation without needing a real SSH connection.
  // find() validates inputs before executing any SSH command.

  it("rejects invalid minsize format", async () => {
    const fakeClient = {} as any;
    await expect(find(fakeClient, { path: "/tmp", minsize: "1M; rm -rf /" })).rejects.toThrow("Invalid minsize format");
  });

  it("rejects invalid maxsize format", async () => {
    const fakeClient = {} as any;
    await expect(find(fakeClient, { path: "/tmp", maxsize: "abc" })).rejects.toThrow("Invalid maxsize format");
  });

  it("rejects maxsize with shell metacharacters", async () => {
    const fakeClient = {} as any;
    await expect(find(fakeClient, { path: "/tmp", maxsize: "10M$(whoami)" })).rejects.toThrow("Invalid maxsize format");
  });

  it("accepts valid size formats", async () => {
    // These would fail at the SSH exec step (no real client), but should pass validation.
    // We just verify they don't throw the validation error.
    const fakeClient = {
      exec: (_cmd: string, cb: (err: Error) => void) => cb(new Error("not connected")),
    } as any;

    // POSIX find units: c (bytes), w (words), b (blocks), k, M, G. No unit = b.
    const validSizes = ["1k", "100M", "5G", "1000c", "512b", "4w", "1024"];
    for (const size of validSizes) {
      // Should reject with SSH error, not validation error
      await expect(find(fakeClient, { path: "/tmp", minsize: size })).rejects.not.toThrow("Invalid minsize format");
    }
  });
});

describe("runtime validation of arguments spliced into the command unquoted", () => {
  // find() and tail() are library exports: a JS caller is not bound by the TypeScript types,
  // so anything placed on the command line without shellQuote must be checked at runtime.
  // An empty object as the client proves the throw happens before any exec.
  const noExec = {} as any;

  it.each([["x"], ["f; id"], ["f d"], [""], [1]])("find rejects type %j", async (type) => {
    await expect(find(noExec, { path: "/tmp", type: type as any })).rejects.toThrow("Invalid type");
  });

  it.each([[-1], [1.5], [Number.NaN], [Number.POSITIVE_INFINITY], ["1; id"], ["2"], [null]])(
    "find rejects maxdepth %j",
    async (maxdepth) => {
      await expect(find(noExec, { path: "/tmp", maxdepth: maxdepth as any })).rejects.toThrow("Invalid maxdepth");
    },
  );

  it.each([["minsize"], ["maxsize"]])("find rejects a non-string %s", async (field) => {
    const evil = { toString: () => "1M; id", [Symbol.toPrimitive]: () => "1M; id" };
    await expect(find(noExec, { path: "/tmp", [field]: evil } as any)).rejects.toThrow(`Invalid ${field}`);
    await expect(find(noExec, { path: "/tmp", [field]: 5 } as any)).rejects.toThrow(`Invalid ${field}`);
  });

  it("find still builds the expected command for valid type and maxdepth", async () => {
    const { client, lastCommand } = capturingClient({ stdout: "/tmp/a\n" });
    await find(client, { path: "/tmp", type: "d", maxdepth: 0 });
    expect(lastCommand()).toBe("find '/tmp' -maxdepth '0' -type 'd'");
  });

  it.each([[0], [-5], [2.5], [Number.NaN], ["10; id"], ["10"]])("tail rejects lines %j", async (lines) => {
    await expect(tail(noExec, "/var/log/syslog", lines as any)).rejects.toThrow("Invalid lines");
  });

  it("tail still builds the expected command for a valid line count", async () => {
    const { client, lastCommand } = capturingClient({ stdout: "x\n" });
    await tail(client, "/var/log/syslog", 25);
    expect(lastCommand()).toBe("tail -n 25 -- '/var/log/syslog'");
  });
});

describe("find error surfacing", () => {
  it("surfaces stderr when find produced no stdout", async () => {
    const client = fakeClient({ stderr: "find: '/nope': No such file or directory", code: 1 });
    await expect(find(client, { path: "/nope" })).rejects.toThrow("No such file or directory");
  });

  it("returns results and silently drops stderr on partial errors", async () => {
    // Classic case: most of the tree is readable, a few subdirs are denied.
    const client = fakeClient({
      stdout: "/var/log/a.log\n/var/log/b.log\n",
      stderr: "find: '/var/log/private': Permission denied",
      code: 1,
    });
    const results = await find(client, { path: "/var/log" });
    expect(results).toEqual(["/var/log/a.log", "/var/log/b.log"]);
  });

  it("returns empty list when find truly found nothing (no stderr)", async () => {
    const client = fakeClient({ stdout: "", stderr: "", code: 0 });
    const results = await find(client, { path: "/empty" });
    expect(results).toEqual([]);
  });
});

describe("tail error surfacing", () => {
  it("throws when tail fails with stderr", async () => {
    const client = fakeClient({ stderr: "tail: cannot open '/nope' for reading: No such file or directory", code: 1 });
    await expect(tail(client, "/nope")).rejects.toThrow("No such file");
  });

  it("throws when tail fails even if grep is set (regression: no longer suppressed)", async () => {
    // grep is set, tail fails — stderr must still surface.
    const client = fakeClient({ stderr: "tail: cannot open '/nope' for reading: No such file or directory", code: 1 });
    await expect(tail(client, "/nope", 100, "error")).rejects.toThrow("No such file");
  });

  it("returns empty string when grep finds no matches (not an error)", async () => {
    // grep exit code 1 with no stderr means "no match" — that's fine.
    const client = fakeClient({ stdout: "", stderr: "", code: 1 });
    const out = await tail(client, "/var/log/app.log", 100, "nonexistent-pattern");
    expect(out).toBe("");
  });

  it("returns output when tail succeeds", async () => {
    const client = fakeClient({ stdout: "line1\nline2\n", code: 0 });
    const out = await tail(client, "/var/log/app.log");
    expect(out).toContain("line1");
  });

  it("returns stdout unchanged when stderr carries only noise (login-shell stty, grep warning)", async () => {
    // A .bashrc running `stty` on a non-tty, or GNU grep's "stray \" warning, writes to
    // stderr while the real lines arrive on stdout -- that must not fail the tail.
    const client = fakeClient({
      stdout: "line1\nline2\n",
      stderr: "stty: 'standard input': Inappropriate ioctl for device\ngrep: warning: stray \\ before -",
      code: 0,
    });
    const out = await tail(client, "/var/log/app.log", 100, "line");
    expect(out).toBe("line1\nline2\n");
  });

  it("still throws when stdout is only whitespace and stderr is set", async () => {
    const client = fakeClient({
      stdout: "\n",
      stderr: "tail: cannot open '/nope' for reading: Permission denied",
      code: 1,
    });
    await expect(tail(client, "/nope")).rejects.toThrow("Permission denied");
  });
});

describe("serviceStatus unknown vs inactive", () => {
  it("marks unknown=true when systemctl could not find the unit", async () => {
    // Real-world output: `systemctl status nope` -> non-zero exit, no Active: line.
    const client = fakeClient({
      stdout: "Unit nope.service could not be found.\n",
      code: 4,
    });
    const status = await serviceStatus(client, "nope");
    expect(status.unknown).toBe(true);
    expect(status.active).toBe(false);
  });

  it("marks unknown=false for a stopped-but-present service", async () => {
    // Real-world output: stopped nginx has an Active: line and exit code 3.
    const client = fakeClient({
      stdout: [
        "* nginx.service - A high performance web server",
        "     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)",
        "     Active: inactive (dead) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(client, "nginx");
    expect(status.unknown).toBe(false);
    expect(status.active).toBe(false);
    expect(status.status).toContain("inactive");
    expect(status.description).toBe("A high performance web server");
  });

  it("pins systemctl's output language with an LC_ALL=C prefix (locale-proof parsing)", async () => {
    // Every regex in serviceStatus is English-anchored (Active:, Main PID:, since). On a
    // remote whose default locale is not English, an unprefixed systemctl answered in its
    // own language and a RUNNING service parsed as active:false, with the status silently
    // falling back to "active" and unknown:false -- a confident wrong answer with no error.
    // The prefix is a literal env assignment before the command, not a shellQuoted operand;
    // the service name keeps its shellQuote discipline and the `--` flag guard.
    const cap = capturingClient({
      stdout: [
        "* nginx.service - A high performance web server",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 1234 (nginx)",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "nginx");
    expect(cap.lastCommand()).toBe("LC_ALL=C systemctl status -- 'nginx' 2>&1");
    expect(status.active).toBe(true);
  });

  it("non-English systemctl output: the LC_ALL=C prefix is what prevents the misparse", async () => {
    // Simulates the output a remote produces in its own locale -- exactly the situation
    // the LC_ALL=C prefix exists to prevent. The English-anchored Active: regex still
    // matches "actif (demarre)" structurally, but "actif" !== "active", so a RUNNING
    // service pins to the wrong answer: active:false, unknown:false, status carrying the
    // French tokens verbatim -- confidently wrong, with no error anywhere. That this
    // happens proves the prefix on the command (asserted below) is load-bearing: with
    // LC_ALL=C, systemctl can never answer in French.
    const cap = capturingClient({
      stdout: [
        "* nginx.service - Serveur web",
        "     Active: actif (demarre) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "nginx");
    expect(cap.lastCommand()).toMatch(/^LC_ALL=C /);
    expect(status.active).toBe(false);
    expect(status.unknown).toBe(false);
    expect(status.status).toBe("actif (demarre)");
    expect(status.description).toBe("Serveur web");
  });

  it("marks unknown=false for an active service", async () => {
    const client = fakeClient({
      stdout: [
        "* nginx.service - A high performance web server",
        "     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 1234 (nginx)",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(client, "nginx");
    expect(status.unknown).toBe(false);
    expect(status.active).toBe(true);
    expect(status.pid).toBe(1234);
    expect(status.description).toBe("A high performance web server");
  });
});

describe("shellQuote (exported helper used by env-prefix + path injection guards)", () => {
  it("wraps simple values in single quotes", () => {
    expect(shellQuote("hello")).toBe("'hello'");
    expect(shellQuote("/var/log/syslog")).toBe("'/var/log/syslog'");
  });

  it("escapes embedded single quotes via the close-escape-reopen pattern", () => {
    // POSIX rule: '...'\''...'  --  close quote, escaped quote, reopen quote.
    expect(shellQuote("it's")).toBe("'it'\\''s'");
  });

  it("makes shell metacharacters inert", () => {
    expect(shellQuote("; rm -rf /")).toBe("'; rm -rf /'");
    expect(shellQuote("$(whoami)")).toBe("'$(whoami)'");
    expect(shellQuote("`id`")).toBe("'`id`'");
    expect(shellQuote("foo | bar")).toBe("'foo | bar'");
  });

  it("handles values with newlines and tabs literally", () => {
    expect(shellQuote("line1\nline2")).toBe("'line1\nline2'");
    expect(shellQuote("a\tb")).toBe("'a\tb'");
  });
});

describe("argument flag-injection hardening", () => {
  it("find `./`-prefixes a leading-dash path so it isn't parsed as a flag", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "-rf" });
    const cmd = cap.lastCommand();
    // Was `find -- '-rf'`. `--` works on GNU findutils but is a GNU extension: BSD/macOS
    // find treats it as a literal path operand, so the command breaks on a BSD remote.
    // `./-rf` is an unambiguous path operand on every find implementation.
    expect(cmd).toMatch(/^find '\.\/-rf'/);
    expect(cmd).not.toContain("--");
  });

  it("find `./`-prefixes the expression operators that don't start with a dash", async () => {
    // `(`, `)`, `!` and `,` are find OPERATORS, so they escape a leading-dash-only guard:
    // `find '('` fails with "find: paths must precede expression", which find() surfaces as
    // a stderr throw. `./(` is a path operand to every find implementation.
    for (const token of ["(", ")", "!", ","]) {
      const cap = capturingClient({ stdout: "", code: 0 });
      await find(cap.client, { path: token });
      expect(cap.lastCommand()).toBe(`find './${token}'`);
    }
  });

  it("find leaves a path that merely contains an operator character alone", async () => {
    // The rewrite is exact-match, not a leading-character class: find only treats these as
    // operators when the operand IS the token, so rewriting these would change the printed
    // result paths for no reason.
    for (const path of ["(archive)/2024", "!important", "/var/log"]) {
      const cap = capturingClient({ stdout: "", code: 0 });
      await find(cap.client, { path });
      expect(cap.lastCommand()).toBe(`find '${path}'`);
    }
  });

  it("tail separates path with `--`", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await tail(cap.client, "-foo.log", 50);
    const cmd = cap.lastCommand();
    expect(cmd).toContain("tail -n 50 -- '-foo.log'");
  });

  it("tail with grep uses `-e` so leading-dash patterns aren't parsed as flags", async () => {
    const cap = capturingClient({ stdout: "", code: 1 });
    await tail(cap.client, "/var/log/app.log", 100, "-v");
    const cmd = cap.lastCommand();
    expect(cmd).toContain("grep -i -e '-v'");
  });

  it("find `./`-prefixes a leading-dash -newer value to disambiguate it as a path", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "/tmp", newer: "-ref" });
    // Measured on GNU findutils 4.10.0: a bare `-ref` is consumed as the reference path,
    // not parsed as an option -- but it sits in the position find parses predicates, so
    // `./-ref` removes that ambiguity on every find flavor. Behavior is identical either
    // way: with the file present both forms reference it, both error when it is absent.
    expect(cap.lastCommand()).toBe("find '/tmp' -newer './-ref'");
  });

  it("find leaves an ordinary -newer path untouched", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "/tmp", newer: "/var/log/syslog" });
    expect(cap.lastCommand()).toBe("find '/tmp' -newer '/var/log/syslog'");
  });

  it("find defuses an exact operator token passed as the -newer operand", async () => {
    // The token arm of defuseFindOperand was only exercised via the path operand;
    // -newer goes through the same defusing, so `(` there must become `./(` too.
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "/tmp", newer: "(" });
    expect(cap.lastCommand()).toBe("find '/tmp' -newer './('");
  });
});

// ---------------------------------------------------------------------------
// find size predicates reach the command string (moved from pool-ops-lifecycle.test.ts)
// ---------------------------------------------------------------------------

describe("find — size predicates reach the command string", () => {
  it("emits `-size +N` for minsize (files BIGGER than N)", async () => {
    // The disk-pressure call operators actually make. `+` and `-` are opposite
    // predicates to find, and swapping them returns the exact complement of the
    // intended set with no error anywhere -- nothing downstream can notice.
    const cap = capturingClient({ stdout: "/var/log/huge.log\n/var/log/old.gz\n", code: 0 });
    const results = await find(cap.client, { path: "/var/log", minsize: "100M" });

    expect(cap.lastCommand()).toBe("find '/var/log' -size '+100M'");
    expect(results).toEqual(["/var/log/huge.log", "/var/log/old.gz"]);
  });

  it("emits `-size -N` for maxsize (files SMALLER than N)", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "/tmp", maxsize: "10M" });
    expect(cap.lastCommand()).toBe("find '/tmp' -size '-10M'");
  });

  it("emits both bounds, minsize first, in fixed order with the other predicates", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, {
      path: "/srv",
      maxdepth: 3,
      type: "f",
      name: "*.log",
      minsize: "1M",
      maxsize: "500M",
      newer: "/etc/passwd",
    });
    expect(cap.lastCommand()).toBe(
      "find '/srv' -maxdepth '3' -type 'f' -name '*.log' -size '+1M' -size '-500M' -newer '/etc/passwd'",
    );
  });

  it("passes the unit-suffixed and bare-number forms through unchanged", async () => {
    for (const [size, expected] of [
      ["512c", "find '/data' -size '+512c'"],
      ["1024", "find '/data' -size '+1024'"],
      ["5G", "find '/data' -size '+5G'"],
    ] as const) {
      const cap = capturingClient({ stdout: "", code: 0 });
      await find(cap.client, { path: "/data", minsize: size });
      expect(cap.lastCommand()).toBe(expected);
    }
  });
});

// ---------------------------------------------------------------------------
// serviceStatus on crashed and masked units (moved from pool-ops-lifecycle.test.ts)
// ---------------------------------------------------------------------------

describe("serviceStatus — crashed and masked units", () => {
  it("reports a FAILED unit as active=false with unknown=false", async () => {
    // `unknown` means "systemctl could not answer at all". A crashed unit answered
    // perfectly well -- it has a parseable `Active:` line -- it just answered
    // "failed". Reporting it as unknown would send an operator hunting for a typo'd
    // unit name instead of reading the exit status that is right there.
    // The fixture omits `Main PID:`, the shape systemd prints when ExecStart never
    // became the main process (status=203/EXEC).
    const cap = capturingClient({
      stdout: [
        "* myapp.service - My Application",
        "     Loaded: loaded (/etc/systemd/system/myapp.service; enabled; preset: enabled)",
        "     Active: failed (Result: exit-code) since Wed 2025-06-04 08:12:03 UTC; 2min ago",
        "    Process: 8123 ExecStart=/usr/local/bin/myapp --serve (code=exited, status=203/EXEC)",
        "        CPU: 3ms",
      ].join("\n"),
      code: 3,
    });

    const status = await serviceStatus(cap.client, "myapp");

    expect(cap.lastCommand()).toBe("LC_ALL=C systemctl status -- 'myapp' 2>&1");
    expect(status.unknown).toBe(false); // systemctl DID answer
    expect(status.active).toBe(false);
    expect(status.status).toBe("failed (Result: exit-code)");
    expect(status.description).toBe("My Application");
    // `since` stops at the first `;`, so the trailing "2min ago" is not swept in.
    expect(status.since).toBe("Wed 2025-06-04 08:12:03 UTC");
    expect(status.pid).toBeUndefined(); // no `Main PID:` line in this shape
    expect(status.name).toBe("myapp");
    expect(status.raw).toContain("status=203/EXEC");
  });

  it("leaves description undefined for a MASKED unit whose header has no ' - '", async () => {
    // A masked unit's header line is just the unit name -- no " - <description>".
    // The description regex must not fall back to scraping the `Loaded: masked` line
    // (which would report "masked (Reason: ...)" as the service's description).
    const cap = capturingClient({
      stdout: [
        "* postfix.service",
        "     Loaded: masked (Reason: Unit postfix.service is masked.)",
        "     Active: inactive (dead)",
      ].join("\n"),
      code: 3,
    });

    const status = await serviceStatus(cap.client, "postfix");

    expect(status.description).toBeUndefined();
    expect(status.unknown).toBe(false); // the `Active:` line parsed
    expect(status.active).toBe(false);
    expect(status.status).toBe("inactive (dead)");
    expect(status.since).toBeUndefined(); // no "since ...;" in a masked unit's output
    expect(status.pid).toBeUndefined();
    expect(status.raw).toContain("Loaded: masked");
  });
});

describe("serviceStatus — parsing edge cases", () => {
  it("anchors `since` to the Active line, not to a journal line that happens to contain one", async () => {
    // A never-started unit's Active line carries no `since`, but `systemctl status` prints the
    // journal tail below it. Matching `since ...;` anywhere returned the log line's text.
    const cap = capturingClient({
      stdout: [
        "* worker.service - Queue worker",
        "     Loaded: loaded (/etc/systemd/system/worker.service; disabled; preset: enabled)",
        "     Active: inactive (dead)",
        "",
        "Jun 04 08:12:03 host worker[812]: idle since 12:00; retrying",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "worker");
    expect(status.status).toBe("inactive (dead)");
    expect(status.since).toBeUndefined();
  });

  it("still reads `since` from the Active line when journal lines follow", async () => {
    const cap = capturingClient({
      stdout: [
        "* nginx.service - A high performance web server",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 1234 (nginx)",
        "",
        "Jan 01 12:00:00 host app[1]: up since boot; ok",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "nginx");
    expect(status.since).toBe("Mon 2025-01-01 12:00:00 UTC");
  });

  it("reads `since` past a second parenthesised state on the Active line (auto-restart)", async () => {
    // A crash-looping unit prints two parenthesised groups before `since`. Anchoring `since`
    // directly after the first group lost it for exactly the unit an operator is debugging.
    const cap = capturingClient({
      stdout: [
        "* myapp.service - My Application",
        "     Active: activating (auto-restart) (Result: exit-code) since Wed 2025-06-04 08:12:03 UTC; 3s ago",
        "",
        "Jun 04 08:12:00 host myapp[1]: idle since 12:00; retrying",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "myapp");
    expect(status.status).toBe("activating (auto-restart)");
    expect(status.since).toBe("Wed 2025-06-04 08:12:03 UTC");
  });

  it("leaves `since` unset when the Active line has no terminating `;` (never reads into the next line)", async () => {
    // systemd can print `since X` with no `; ago` suffix. The `since` group is bounded to the
    // Active line, so it must not run across the newline to the next line's first `;`.
    const cap = capturingClient({
      stdout: [
        "* nginx.service - A high performance web server",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC",
        "   Main PID: 42; extra",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "nginx");
    expect(status.status).toBe("active (running)");
    expect(status.since).toBeUndefined();
    expect(status.pid).toBe(42);
  });

  it("reads no pid from a journal line for an inactive unit with no Main PID line", async () => {
    // Only the status header (text before the first blank line) describes the unit. A journal
    // line quoting "Main PID: 1234" used to be reported as the dead unit's pid.
    const cap = capturingClient({
      stdout: [
        "○ worker.service - Queue worker",
        "     Loaded: loaded (/etc/systemd/system/worker.service; disabled; preset: enabled)",
        "     Active: inactive (dead)",
        "",
        "Jun 04 08:12:03 host systemd[1]: worker.service: Main PID: 1234 exited",
        "Jun 04 08:12:04 host worker[9]:    Main PID: 1234 (worker)",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "worker");
    expect(status.status).toBe("inactive (dead)");
    expect(status.pid).toBeUndefined();
  });

  it("still parses an active unit's own Main PID when journal lines quote another", async () => {
    const cap = capturingClient({
      stdout: [
        "● nginx.service - A high performance web server",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 777 (nginx)",
        "     CGroup: /system.slice/nginx.service",
        "             └─777 /usr/sbin/nginx -g 'Main PID: 1234'",
        "",
        "Jan 01 12:00:00 host app[1]:    Main PID: 1234 (other)",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "nginx");
    expect(status.pid).toBe(777);
  });

  it("ignores a Main PID quoted on a CGroup process line inside the header", async () => {
    // CGroup lines list process command lines, which are arbitrary text. The field must be
    // the line's own key, not a substring of a process's arguments.
    const cap = capturingClient({
      stdout: [
        "● job.service - Oneshot job",
        "     Active: active (exited) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "     CGroup: /system.slice/job.service",
        "             └─55 /bin/sh -c 'echo Main PID: 1234'",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "job");
    expect(status.status).toBe("active (exited)");
    expect(status.pid).toBeUndefined();
  });

  it.each([
    ["●", "active (running)", 0],
    ["○", "inactive (dead)", 3],
    ["×", "failed (Result: exit-code)", 3],
  ])("parses a %s-bulleted header with CRLF line endings", async (bullet, state, code) => {
    const cap = capturingClient({
      stdout: [
        `${bullet} app.service - My App`,
        "     Loaded: loaded (/etc/systemd/system/app.service; enabled; preset: enabled)",
        `     Active: ${state} since Wed 2025-06-04 08:12:03 UTC; 3s ago`,
        "   Main PID: 4321 (app)",
        "",
        "Jun 04 08:12:00 host app[1]:    Main PID: 1234 (x)",
        "",
      ].join("\r\n"),
      code,
    });
    const status = await serviceStatus(cap.client, "app");
    expect(status.status).toBe(state);
    expect(status.active).toBe(state.startsWith("active "));
    expect(status.description).toBe("My App");
    expect(status.since).toBe("Wed 2025-06-04 08:12:03 UTC");
    expect(status.pid).toBe(4321);
    expect(status.unknown).toBe(false);
  });

  it("reads no Active state from a journal line when the header has none", async () => {
    // A cut-off or non-standard header: the journal's "Active: active (running) since ...;"
    // must not stand in for the unit's own state.
    const cap = capturingClient({
      stdout: [
        "× app.service",
        "     Loaded: loaded (/etc/systemd/system/app.service; enabled; preset: enabled)",
        "",
        "Jun 04 08:12:00 host app[1]:      Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "app");
    expect(status.active).toBe(false);
    expect(status.status).toBe("inactive");
    expect(status.since).toBeUndefined();
    expect(status.unknown).toBe(true);
  });

  it("reads no description from a journal line when the header has none", async () => {
    const cap = capturingClient({
      stdout: [
        "● postfix.service",
        "     Loaded: masked (Reason: Unit postfix.service is masked.)",
        "     Active: inactive (dead)",
        "",
        "-- postfix.service - Fake description from the journal",
        "postfix.service - Another fake description",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "postfix");
    expect(status.description).toBeUndefined();
    expect(status.status).toBe("inactive (dead)");
  });

  it("finds the header past login-shell rc noise and its blank line", async () => {
    // A login shell's .bashrc (stty on a non-tty) writes before systemctl, and 2>&1 folds it
    // into stdout. Taking the first blank-line block from offset 0 made the noise the header.
    const cap = capturingClient({
      stdout: [
        "stty: 'standard input': Inappropriate ioctl for device",
        "",
        "● a.service - A",
        "     Loaded: loaded (/etc/systemd/system/a.service; enabled; preset: enabled)",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 321 (a)",
        "",
        "Jan 01 12:00:00 host a[1]:    Main PID: 1234 (x)",
        "Jan 01 12:00:00 host a[1]:      Active: failed (Result: x) since Tue 2025-01-02 00:00:00 UTC; ago",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "a");
    expect(status).toMatchObject({
      active: true,
      status: "active (running)",
      description: "A",
      since: "Mon 2025-01-01 12:00:00 UTC",
      pid: 321,
      unknown: false,
    });
  });

  it.each([
    ["a hostname", "myhost.example.com"],
    ["a version string", "v1.2.3"],
    ["a dashed dotted line", "x.y - z"],
  ])("does not take rc noise shaped like a unit line (%s) as the header", async (_label, noise) => {
    // UNIT_LINE matches any dotted token on its own line, so the header is anchored on the
    // first indented Loaded:/Active: key, not on the first UNIT_LINE match anywhere.
    const cap = capturingClient({
      stdout: [
        noise,
        "",
        "● a.service - A",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 42 (a)",
        "",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "a");
    expect(status).toMatchObject({
      active: true,
      status: "active (running)",
      description: "A",
      since: "Mon 2025-01-01 12:00:00 UTC",
      pid: 42,
      unknown: false,
    });
  });

  it("still reads a key-less (masked/minimal) header from a bare unit line", async () => {
    const cap = capturingClient({ stdout: "stty: noise\n\n○ a.service - A\n", code: 3 });
    const status = await serviceStatus(cap.client, "a");
    expect(status.description).toBe("A");
  });

  it("reports an empty unit-line description as undefined", async () => {
    const cap = capturingClient({
      stdout: ["● a.service - ", "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago"].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "a");
    expect(status.description).toBeUndefined();
  });

  it("finds a header with no unit line by its indented Loaded:/Active: keys past rc noise", async () => {
    const cap = capturingClient({
      stdout: [
        "stty: 'standard input': Inappropriate ioctl for device",
        "",
        "     Loaded: loaded (/etc/systemd/system/a.service; enabled; preset: enabled)",
        "     Active: active (running) since Mon 2025-01-01 12:00:00 UTC; 1h ago",
        "   Main PID: 55 (a)",
        "",
        "Jan 01 12:00:00 host a[1]:    Main PID: 1234 (x)",
      ].join("\n"),
      code: 0,
    });
    const status = await serviceStatus(cap.client, "a");
    expect(status).toMatchObject({ active: true, status: "active (running)", pid: 55, unknown: false });
  });

  it("reads the description from an ASCII `x`-glyph unit line", async () => {
    const cap = capturingClient({
      stdout: [
        "x foo.service - Foo",
        "     Active: failed (Result: exit-code) since Wed 2025-06-04 08:12:03 UTC; 3s ago",
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "foo");
    expect(status.description).toBe("Foo");
    expect(status.status).toBe("failed (Result: exit-code)");
  });

  it.each([
    ["inactive (dead)", "9 (code=exited, status=0/SUCCESS)"],
    ["failed (Result: signal)", "9 (code=killed, signal=KILL)"],
  ])("reports no live pid for a %s unit whose Main PID line records an exited process", async (state, mainPid) => {
    const cap = capturingClient({
      stdout: [
        "○ job.service - Job",
        `     Active: ${state} since Wed 2025-06-04 08:12:03 UTC; 3s ago`,
        `   Main PID: ${mainPid}`,
      ].join("\n"),
      code: 3,
    });
    const status = await serviceStatus(cap.client, "job");
    expect(status.status).toBe(state);
    expect(status.pid).toBeUndefined();
  });

  it("derives `active` and `status` from the same exit-code fallback when no Active line parses", async () => {
    // Exit 0 with no `Active:` line (a non-systemd shim, a cut-off output, a format change)
    // used to report status "active" beside active:false. `systemctl status` exits 0 only
    // for an active unit, so both fields now say so.
    const ok = await serviceStatus(capturingClient({ stdout: "nginx is running\n", code: 0 }).client, "nginx");
    expect(ok).toMatchObject({ active: true, status: "active", unknown: false });

    // The non-zero side is unchanged: no Active line + non-zero exit is `unknown`.
    const missing = await serviceStatus(capturingClient({ stdout: "no such unit\n", code: 4 }).client, "nope");
    expect(missing).toMatchObject({ active: false, status: "inactive", unknown: true });
  });
});

// ---------------------------------------------------------------------------
// ~ in find/tail paths reaches the remote shell as "$HOME", not a quoted literal
// ---------------------------------------------------------------------------

describe("find/tail expand a leading ~ through the remote shell", () => {
  // shellQuote alone made `~/app.log` a literal: `tail: cannot open '~/app.log'`. The
  // current user's `~` is rewritten to "$HOME" (double-quoted, so the remote shell expands
  // it but does not word-split it) and the rest stays single-quoted.
  it.each([
    ["~", `find "$HOME"`],
    ["~/", `find "$HOME"/''`],
    ["~/a b", `find "$HOME"/'a b'`],
    // The leading-dash defusal is for the operand as find sees it, and "$HOME"/... never
    // starts with `-`, so no `./` is added in front of "$HOME".
    ["~/-x", `find "$HOME"/'-x'`],
    ["~/it's", `find "$HOME"/'it'\\''s'`],
    // Another user's home is not expanded (same rule as expandTilde in ssh.ts): it stays a
    // quoted literal, and the remote's own "No such file" names exactly what was passed.
    ["~user/x", `find '~user/x'`],
    ["~backup", `find '~backup'`],
  ])("find path %s", async (path, expected) => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path });
    expect(cap.lastCommand()).toBe(expected);
  });

  it("find expands ~ in the -newer operand too", async () => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await find(cap.client, { path: "~/logs", newer: "~/-stamp" });
    expect(cap.lastCommand()).toBe(`find "$HOME"/'logs' -newer "$HOME"/'-stamp'`);
  });

  it.each([
    ["~", `tail -n 100 -- "$HOME"`],
    ["~/a b", `tail -n 100 -- "$HOME"/'a b'`],
    ["~/-x", `tail -n 100 -- "$HOME"/'-x'`],
    ["~user/x", `tail -n 100 -- '~user/x'`],
  ])("tail path %s", async (path, expected) => {
    const cap = capturingClient({ stdout: "", code: 0 });
    await tail(cap.client, path, 100);
    expect(cap.lastCommand()).toBe(expected);
  });
});
