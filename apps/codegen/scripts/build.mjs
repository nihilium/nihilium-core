// Build script for the nihilium-pq-codegen CLI.
//
// esbuild bundles src/index.ts and its whole dependency graph — including the workspace
// package @nihilium-pq/core — into a single self-contained dist/cli.js, so the published
// package runs with plain `npx @nihilium-pq/codegen` and none of the unpublished @nihilium-pq/*
// workspace links need to exist on the consumer. The entry carries a `#!/usr/bin/env node`
// shebang which esbuild preserves.

import { build } from "esbuild";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = resolve(root, "dist/cli.js");

mkdirSync(dirname(outfile), { recursive: true });

await build({
  entryPoints: [resolve(root, "src/index.ts")],
  outfile,
  bundle: true,
  platform: "node",
  target: "node20",
  format: "cjs",
  // Resolve @nihilium-pq/core to its BROWSER entry: codegen only needs the module library +
  // collection compilation (in common_index), and the browser entry provides those while
  // stubbing the server pieces (Processor, key backends, data stream). It also resolves the wasm
  // packages to their inline builds, which carry the wasm inside the bundle.
  conditions: ["browser"],
  legalComments: "none",
  logLevel: "info",
});

chmodSync(outfile, 0o755);

console.log(`Built ${outfile}`);
