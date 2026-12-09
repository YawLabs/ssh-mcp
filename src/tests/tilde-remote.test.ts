import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Client } from "ssh2";
import { describe, expect, it } from "vitest";
import type { z } from "zod";
import { makeDir } from "../ssh.js";
import { registerTools } from "../tools.js";

// SFTP has no shell, so `~` is never expanded there. makeDir used to walk "~/a" as a
// relative path and create a literal "./~" directory in the SFTP working directory.
// Like the other SFTP tools (which refuse ~ via AbsoluteRemotePathSchema), it now refuses.

function fakeSftpClient() {
  const mkdirCalls: string[] = [];
  const sftp = {
    mkdir: (p: string, cb: (err: Error | null) => void) => {
      mkdirCalls.push(p);
      cb(null);
    },
    stat: (_p: string, cb: (err: Error | null) => void) => cb(new Error("No such file")),
    end: () => {},
  };
  const client = { sftp: (cb: (err: null, s: unknown) => void) => cb(null, sftp) } as unknown as Client;
  return { client, mkdirCalls };
}

describe("makeDir refuses a leading ~", () => {
  it.each([
    ["~", false],
    ["~/a/b", true],
    ["~/a", false],
    ["~user/a", true],
  ])("%s (recursive=%s) is refused before any mkdir", async (path, recursive) => {
    const { client, mkdirCalls } = fakeSftpClient();
    await expect(makeDir(client, path, recursive)).rejects.toThrow(/~ is not expanded/);
    expect(mkdirCalls).toEqual([]);
  });

  it("a literal ~-named directory is still reachable as ./~name", async () => {
    const { client, mkdirCalls } = fakeSftpClient();
    await makeDir(client, "./~backup");
    expect(mkdirCalls).toEqual(["./~backup"]);
  });
});

describe("ssh_mkdir path schema", () => {
  let schema: z.ZodTypeAny | undefined;
  const fakeServer = {
    tool: (name: string, _desc: string, shape: Record<string, z.ZodTypeAny>) => {
      if (name === "ssh_mkdir") schema = shape.path;
    },
  } as unknown as McpServer;
  registerTools(fakeServer);

  it.each(["~", "~/a", "~user/a"])("rejects %s", (p) => {
    const r = schema?.safeParse(p);
    expect(r?.success).toBe(false);
    if (r && !r.success) expect(r.error.issues[0].message).toMatch(/~ is not expanded/);
  });

  it.each(["/srv/a", "a/b", "./~backup"])("accepts %s", (p) => {
    expect(schema?.safeParse(p).success).toBe(true);
  });
});
