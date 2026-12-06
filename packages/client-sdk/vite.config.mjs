import { defineConfig } from 'vite';
import wasm from 'vite-plugin-wasm';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

// This package is the protocol's only public browser surface. It must be installable
// standalone: @nihilium/core and @nihilium/zkp-circuits are inlined here (they are
// unpublished internals), so nothing in dist/ may reference them at runtime OR in the
// type declarations. This config emits the JS bundle only; the self-contained .d.ts is
// produced separately by rollup.dts.config.mjs (rollup-plugin-dts), because that tool
// inlines every referenced type -- api-extractor insists on keeping npm deps external,
// which is wrong for a zero-dependency package.
export default defineConfig({
  plugins: [
    // No vite-plugin-top-level-await: the build targets esnext, so wasm instantiation emits
    // NATIVE top-level await. Native TLA propagates through the module graph automatically,
    // so any consumer (whatever bundler) correctly awaits the SDK's init before reading its
    // exports. The __tla transform would instead gate exports behind a promise that only the
    // SDK's own plugin-processed modules await, leaving external consumers with undefined.
    wasm(),
    nodePolyfills({
      include: ['buffer', 'process', 'util', 'stream', 'events'],
      globals: { Buffer: true, global: true, process: true },
    }),
  ],
  optimizeDeps: {
    esbuildOptions: { target: 'esnext' },
  },
  resolve: {
    // 'browser' first: @nihilium/core must resolve to its browser entry, whose
    // Processor/DataStream/Persistence are stubs and whose native dlog-solver-rs
    // addon is absent.
    conditions: ['browser', 'import', 'module', 'default'],
  },
  build: {
    lib: {
      // Two entries: the main SDK and the flat `types` subpath. Vite shares chunks
      // between them, so dist/types.mjs is a thin re-export of the common bundle.
      entry: { index: 'src/index.ts', types: 'src/types.ts' },
      formats: ['es'],
      fileName: (_format, name) => `${name}.mjs`,
    },
    target: 'esnext',
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      // poseidon-lite stays external (a declared runtime dep) so cryptoTools.poseidonTools
      // keeps its value namespace; everything else is inlined for a standalone tarball.
      // @nihilium/groth16-ark (the arkworks prover glue; its wasm comes from IPFS) stays external
      // too: its multi-thread glue spawns a worker via new URL(..., import.meta.url), which only
      // the consuming app's bundler can resolve -- once bundled here, the reference is unusable.
      external: ['poseidon-lite', '@zkpassport/utils', /^@nihilium\/groth16-ark(\/|$)/],
    },
    chunkSizeWarningLimit: 100000,
  },
});
