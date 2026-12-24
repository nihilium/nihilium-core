import { defineConfig } from 'vite';
import { fileURLToPath } from 'node:url';

const src = (p) => fileURLToPath(new URL(p, import.meta.url));

// The Node build of the client SDK.
//
// The browser build (vite.config.mjs) inlines everything for a standalone tarball. This one does
// NOT: it inlines only @nihilium-pq/* (which are unpublished, so there is no choice) and leaves every
// published dependency external, to be resolved from node_modules at runtime.
//
// That is the whole point. A dependency with environment-specific behaviour (worker spawning, file
// access, wasm loading) keeps running its own environment detection instead of having it re-plumbed
// by a bundler.
/**
 * Packages that must be **bundled** rather than externalized, because their ESM/CJS interop breaks
 * under Node's own resolver.
 *
 * Rollup emits ESM `import` syntax for externals, so Node has to infer named exports across a CJS
 * boundary with cjs-module-lexer. For these it infers wrongly:
 *
 *   - crypto-js and fixed-merkle-tree are CJS-only; a `fixed-merkle-tree` import came back as a non-constructor ("X0 is not a constructor").
 *
 * Bundling hands the interop to Vite's commonjs plugin, which gets it right. Both are pure
 * computation with no runtime environment behaviour, so nothing is lost.
 *
 * Determined empirically by importing every external under plain `node`; `npm run deps:node`
 * reports what the build reaches for. A new dependency that fails that import belongs here.
 */
const INLINE = [
    'crypto-js',
    'fixed-merkle-tree',
];

export default defineConfig({
  resolve: {
    // 'node' first, so dependencies with separate node and browser entries resolve to the node one.
    // Browser entries tend to create workers from Blob URLs -- `new Worker("blob:nodedata:...")` --
    // and Node's Worker accepts only file paths and data: URLs. Such a failure appears at proving
    // time, never at import, so it is invisible to any test that does not actually prove.
    conditions: ['node', 'import', 'module', 'default'],
    alias: [
      // Order matters: the /types subpath must precede the bare package.
      { find: '@nihilium-pq/core/types', replacement: src('../core/src/types/public.ts') },
      {
        // Source, not dist -- and specifically the *browser* source entry. Both prebuilt entries
        // are traps for a Node build:
        //   - dist/browser/index.browser.mjs is already bundled for the browser by core's own
        //     build, so re-bundling it keeps browser-only code paths this config exists to avoid.
        //   - dist/index.js (core's node build) exports the real Processor and the other server
        //     pieces, which have no place in a client SDK.
        //
        // `index.browser.ts` is `common_index` plus stubs for Processor/DataStream/Persistence:
        // despite the name it is really "the client surface without the server pieces", which is
        // correct for a client SDK in any environment. It also keeps this build's runtime surface
        // identical to the browser build's, which is what lets both share one set of declarations.
        find: '@nihilium-pq/core',
        replacement: src('../core/src/index.browser.ts'),
      },
      { find: '@nihilium-pq/zkp-circuits', replacement: src('../zkp-circuits/src/index.ts') },
      {
        // The inline entry (wasm embedded as base64, initialised synchronously), as in the browser
        // build. crypto-rs's `node` condition points at wasm-pack's nodejs glue, which reads
        // `${__dirname}/nihilium_crypto_bg.wasm` at load time: once bundled into this ESM output,
        // `__dirname` does not exist and the SDK cannot even be imported.
        find: /^@nihilium-pq\/crypto-rs$/,
        replacement: src('../crypto-rs/pkg-web/inline.js'),
      },
      {
        // Same reason, same remedy: the seal cryptography's `node` entry reads its wasm file from
        // `__dirname`.
        find: /^@nihilium-pq\/seal-crypto$/,
        replacement: src('../seal-crypto/pkg-web/inline.js'),
      },
    ],
  },
  build: {
    lib: {
      entry: {
        index: 'src/index.node.ts',
        types: 'src/types.ts',
        server: 'src/server/index.ts',
      },
      formats: ['es'],
      fileName: (_format, name) => `${name}.mjs`,
    },
    target: 'node20',
    outDir: 'dist/node',
    // Wipes dist/node only, not dist -- so the browser build's output (which must be produced
    // first, since its own emptyOutDir wipes all of dist) survives. Leaving this false let stale
    // chunks from a previous build linger, which made `deps:node` report externals that the current
    // build had already inlined.
    emptyOutDir: true,
    rollupOptions: {
      // Inline our own source and @nihilium-pq/*; externalize every other bare specifier. Expressed as
      // a predicate rather than a hand-written list so a newly-added dependency is externalized by
      // default -- the safe direction. `npm run deps:node` reports what the build actually reached
      // for, which is what package.json's dependencies must cover.
      external: (id) => {
        if (id.startsWith('.') || id.startsWith('/') || id.startsWith('\0')) return false;
        // A declared runtime dependency, like in the browser build (see vite.config.mjs).
        if (/^@nihilium-pq\/groth16-ark(\/|$)/.test(id)) return true;
        if (id.startsWith('@nihilium-pq/')) return false;
        if (INLINE.some((pkg) => id === pkg || id.startsWith(`${pkg}/`))) return false;
        return true;
      },
      output: {
        preserveModules: false,
        // zkp-circuits/src/circom-wrapper.ts loads circuit files in Node through bare CJS
        // `require('fs' | 'path' | 'https' | 'http' | 'url')`, guarded by `typeof window ===
        // 'undefined'`. That branch is dead in the browser build and never ran; under Node it runs
        // and throws "require is not defined in ES module scope".
        //
        // Those modules are genuinely needed there -- it is how circuits are read from disk -- so
        // the branch cannot simply be compiled out. Supplying a real createRequire is the honest
        // accommodation, and it belongs in the build rather than in every consumer.
        //
        // The upstream fix is to make circom-wrapper use static `node:` imports; that is a change
        // to @nihilium-pq/zkp-circuits and is proposed separately rather than made here.
        banner:
          "import { createRequire as __nihiliumCreateRequire } from 'node:module';\n" +
          "const require = __nihiliumCreateRequire(import.meta.url);\n",
      },
    },
    chunkSizeWarningLimit: 100000,
    sourcemap: true,
  },
});
