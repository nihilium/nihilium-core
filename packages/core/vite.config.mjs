import { defineConfig } from 'vite';
import { resolve } from 'path';
import { fileURLToPath, URL } from 'url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  build: {
    lib: {
      // Two ESM entries: the main browser bundle and the flat `types` barrel. The barrel
      // must be emitted as ESM here (not just the CJS tsc output) so client-sdk's browser
      // build can bundle @nihilium-pq/core/types without dragging CJS `require`/`exports` in.
      entry: {
        'index.browser': resolve(__dirname, 'src/index.browser.ts'),
        'types': resolve(__dirname, 'src/types/public.ts'),
      },
      name: 'PrivacyLib',
      fileName: (_format, entryName) => `${entryName}.mjs`,
      formats: ['es']
    },
    outDir: 'dist/browser',
    sourcemap: true,
    rollupOptions: {
      external: [
        'fs', 'fs/promises', 'path', 'os', 'util', 'events', 'querystring', 'url', 
        'http', 'https', 'net', 'tls', 'zlib', 'assert', 'constants', 'domain', 
        'punycode', 'string_decoder', 'timers', 'tty', 'vm', 'v8', 'inspector', 
        'perf_hooks', 'trace_events', 'async_hooks', 'child_process', 'cluster', 
        'dgram', 'dns', 'module', 'readline', 'repl', 'sys', 'wasi', 'webstreams',
        'worker_threads', 'stream/promises',
        // Left to the final bundle (client-sdk): the arkworks multi-thread glue spawns a worker via
        // new URL(..., import.meta.url), which cannot be re-bundled once bundled here.
        /^@nihilium-pq\/groth16-ark(\/|$)/,
      ],
      output: {
        globals: {
          // Add any global variables if needed
        }
      }
    },
    target: 'esnext'
  },
  define: {
    global: 'globalThis'
  },
  // Handle WASM files
  assetsInclude: ['**/*.wasm']
});