import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeEach, describe, expect, it, vi } from "vitest";

// tsup runs an array config's entries concurrently (Promise.all in its
// build()). The CLI entry had clean: true, which globs and unlinks dist/** at
// the start of ITS build while the library entry writes dist/server.js, and
// nothing ordered the two: a slow unlink (Defender scanning dist/) could delete
// dist/server.js, the package's only exports entry, after it was written. The
// config now clears dist/ itself, once, before either build starts, and neither
// entry cleans.
const rmSync = vi.fn();
vi.mock("node:fs", async (importOriginal) => ({ ...(await importOriginal<typeof import("node:fs")>()), rmSync }));

const REPO_ROOT = resolve(__dirname, "../..");

type Entry = { clean?: boolean; entry?: Record<string, string> };
const load = async () =>
  (await import(pathToFileURL(resolve(REPO_ROOT, "tsup.config.ts")).href)) as {
    default: Entry[] | ((options: Record<string, unknown>) => Entry[] | Promise<Entry[]>);
  };

describe("tsup.config.ts", () => {
  beforeEach(() => rmSync.mockClear());

  it("does not touch dist/ on import", async () => {
    await load();
    expect(rmSync).not.toHaveBeenCalled();
  });

  it("clears dist/ once before the builds, and no entry cleans concurrently", async () => {
    const { default: config } = await load();
    expect(typeof config, "the config must be a function so the clear runs before tsup's builds").toBe("function");
    if (typeof config !== "function") return;
    const entries = await config({});
    expect(rmSync).toHaveBeenCalledTimes(1);
    expect(rmSync).toHaveBeenCalledWith(resolve(REPO_ROOT, "dist"), { recursive: true, force: true });
    expect(entries.flatMap((e) => Object.keys(e.entry ?? {}))).toEqual(["index", "server"]);
    for (const e of entries) expect(e.clean, `entry ${JSON.stringify(e.entry)} must not clean`).toBe(false);
  });
});
