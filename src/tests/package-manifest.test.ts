import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));

describe("package.json exports", () => {
  it('lists the "types" condition first', () => {
    // TypeScript takes the first condition that matches, in object order, and
    // "types" is meant to come first. With "import" ahead of it, consumers on
    // moduleResolution node16/bundler found the declarations only because
    // dist/server.d.ts happens to sit next to dist/server.js; renaming either
    // would have lost the types silently.
    const root = pkg.exports["."];
    expect(Object.keys(root)[0]).toBe("types");
    expect(root.types).toBe("./dist/server.d.ts");
    expect(root.import).toBe("./dist/server.js");
  });
});
