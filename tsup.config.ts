import { defineConfig } from "tsup";

export default defineConfig([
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
    clean: true,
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
]);
