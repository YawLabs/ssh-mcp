import { afterEach, describe, expect, it, vi } from "vitest";

// mockConfig is read by the vi.mock factory below. Set it before each test.
let mockConfig: string | null = null;

vi.mock("node:fs", async () => {
  const actual = await vi.importActual<typeof import("node:fs")>("node:fs");
  return {
    ...actual,
    existsSync: (p: unknown) =>
      String(p).endsWith("config") && String(p).includes(".ssh") ? mockConfig !== null : actual.existsSync(p as string),
    readFileSync: (p: unknown, ...args: unknown[]) =>
      String(p).endsWith("config") && String(p).includes(".ssh") && mockConfig !== null
        ? mockConfig
        : actual.readFileSync(p as string, ...(args as [])),
  };
});

afterEach(() => {
  mockConfig = null;
});

import { checkSshConfig } from "../diagnose.js";

describe("checkSshConfig host block parsing", () => {
  it("captures directives after an empty line within a Host block", () => {
    mockConfig = ["Host myserver", "  User myuser", "", "  Port 2222"].join("\n");

    const result = checkSshConfig("myserver");
    expect(result.status).toBe("ok");
    // Both directives must appear — the empty line must not exit the block.
    expect(result.message).toContain("User myuser");
    expect(result.message).toContain("Port 2222");
  });

  it("does not bleed directives from an unrelated Host block", () => {
    mockConfig = ["Host other", "  User root", "", "Host myserver", "  User myuser"].join("\n");

    const result = checkSshConfig("myserver");
    expect(result.message).toContain("User myuser");
    expect(result.message).not.toContain("User root");
  });

  it("captures wildcard Host * directives that apply to all hosts", () => {
    mockConfig = ["Host *", "  ServerAliveInterval 60", "", "Host myserver", "  User myuser"].join("\n");

    const result = checkSshConfig("myserver");
    expect(result.message).toContain("ServerAliveInterval 60");
    expect(result.message).toContain("User myuser");
  });

  it("returns 'no config entry' when host is not in the file", () => {
    mockConfig = ["Host other", "  User root"].join("\n");

    const result = checkSshConfig("myserver");
    expect(result.status).toBe("ok");
    expect(result.message).toMatch(/no.*config.*entry|defaults/i);
  });
});

// Host matching, measured against OpenSSH_10.6p2 and OpenSSH_for_Windows_9.5p2 with
// `ssh -F <file> -G <host>` (config: `User globaluser`, `Host Prod` + `Port 2222`,
// `Host a?c` + `Port 3333`, `Host x,y` + `Port 4444`):
//   prod -> port 22, Prod -> port 2222, PROD -> port 22, abc -> 3333, x -> 22,
//   and every host got `user globaluser`.
describe("checkSshConfig matches the way ssh -G does", () => {
  it("Host patterns are case-SENSITIVE against the host as typed (measured)", () => {
    // ssh matches Host patterns against the name as given on the command line, before
    // it lowercases it for HostName, so `Host Prod` selects `Prod` but not `prod`.
    // Folding case here would report a block ssh does NOT apply.
    mockConfig = ["Host Prod", "  Port 2222"].join("\n");
    expect(checkSshConfig("Prod").message).toContain("Port 2222");
    expect(checkSshConfig("prod").message).not.toContain("Port 2222");
    expect(checkSshConfig("PROD").message).not.toContain("Port 2222");
  });

  it("shows global directives before the first Host line: they apply to every host", () => {
    mockConfig = ["User globaluser", "# a comment", "", "Host other", "  Port 1"].join("\n");
    const r = checkSshConfig("myserver");
    expect(r.message).toContain("User globaluser");
    expect(r.message).not.toContain("Port 1");
    expect(checkSshConfig("other").message).toMatch(/User globaluser[\s\S]*Port 1/);
  });

  it("does not treat directives after a Match block as globals", () => {
    mockConfig = ["Match user root", "  Port 7", "Host other", "  Port 1"].join("\n");
    expect(checkSshConfig("myserver").message).not.toContain("Port 7");
  });

  it("`?` matches exactly one character", () => {
    mockConfig = ["Host a?c", "  Port 3333"].join("\n");
    expect(checkSshConfig("abc").message).toContain("Port 3333");
    expect(checkSshConfig("ac").message).not.toContain("Port 3333");
    expect(checkSshConfig("abbc").message).not.toContain("Port 3333");
  });

  it("regex metacharacters in a pattern are literal", () => {
    mockConfig = ["Host srv[12].example.com", "  Port 9"].join("\n");
    expect(checkSshConfig("srv[12].example.com").message).toContain("Port 9");
    expect(checkSshConfig("srv1.example.com").message).not.toContain("Port 9");
    expect(checkSshConfig("srv[12]Xexample.com").message).not.toContain("Port 9");
  });

  it("a negated pattern excludes the whole line even when another pattern matches", () => {
    mockConfig = ["Host * !prod-*", "  User deploy"].join("\n");
    expect(checkSshConfig("web1").message).toContain("User deploy");
    expect(checkSshConfig("prod-db").message).not.toContain("User deploy");
  });

  it("a comma in a Host pattern is literal, not a list separator (measured)", () => {
    mockConfig = ["Host x,y", "  Port 4444"].join("\n");
    expect(checkSshConfig("x").message).not.toContain("Port 4444");
  });

  it("a pathological wildcard pattern finishes in linear time", () => {
    mockConfig = ["Host *a*a*a*a*a*a*a*a*a*a*a*a*b", "  Port 5"].join("\n");
    const host = "a".repeat(250);
    const start = performance.now();
    const r = checkSshConfig(host);
    // Generous on purpose: backtracking 12 wildcards over 250 chars takes far longer
    // than a second, while linear code under a loaded full-suite run (GC pauses,
    // CPU starvation from the spawn-heavy files) can pass a tight 50ms bound.
    expect(performance.now() - start).toBeLessThan(1000);
    expect(r.message).not.toContain("Port 5");
    expect(checkSshConfig(`${host}b`).message).toContain("Port 5");
  });
});
