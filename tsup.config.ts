import { rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "tsup";

// dist/ is cleared HERE, once, before tsup starts either build -- not with
// `clean: true` on an entry. tsup runs an array config's entries concurrently
// (Promise.all in its build()), so the CLI entry's clean, a glob-and-unlink of
// dist/**, raced the library entry writing dist/server.js: nothing ordered
// them, and a slow unlink (Defender scanning dist/) could delete the package's
// only exports entry after it was written. A function config runs once, before
// the builds. In `tsup --watch` that means once per start, not per rebuild:
// a rebuild can leave an old dist/chunk-*.js behind, which nothing imports.
// import.meta.url is this file's own URL under tsup too (bundle-require
// injects the source path), so this is the repo's dist/ whatever the cwd.
const DIST = resolve(dirname(fileURLToPath(import.meta.url)), "dist");

export default defineConfig(() => {
  rmSync(DIST, { recursive: true, force: true });
  return [
    {
      entry: { index: "src/index.ts" },
      format: ["esm"],
      // src/index.ts loads the server modules with import() so --version answers
      // before ssh2 and the MCP SDK load. That needs code splitting, stated here
      // rather than left to tsup's ESM default: with splitting OFF esbuild inlines
      // the import()ed modules behind lazy initialisers but hoists THEIR static
      // imports (`import { Client } from "ssh2"`, the SDK's McpServer) to the top
      // of dist/index.js, so ssh2 would load before the --version check again.
      // With it on they land in dist/chunk-*.js, reached only through import();
      // package.json "files" ships all of dist/, chunks included.
      splitting: true,
      dts: false,
      clean: false,
      target: "node18",
      banner: { js: "#!/usr/bin/env node" },
    },
    {
      entry: { server: "src/server.ts" },
      format: ["esm"],
      // Declarations come from `tsc -p tsconfig.build.json` in the build script,
      // not from tsup: neither of tsup 9.0.0's dts engines can drive TypeScript 7
      // (re-measured 2026-12-08). See tsconfig.build.json for the exact errors.
      dts: false,
      clean: false,
      target: "node18",
    },
  ];
});
