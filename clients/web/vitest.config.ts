import { defineConfig } from "vitest/config";
import wasm from 'vite-plugin-wasm';
import topLevelAwait from 'vite-plugin-top-level-await';

// vite-plugin-wasm inlines the .wasm bytes only for SSR or when it finds a
// plugin named "vitest", a check that no longer matches on Vitest 5. Without
// this, jsdom tests try to fetch() a /@fs/ path and fail.
const wasmPlugin = wasm();
const inlineWasm = {
  ...wasmPlugin,
  load(id: string) {
    return wasmPlugin.load(id, { ssr: true });
  },
};

export default defineConfig({
  // Vitest does NOT merge vite.config.ts and vitest.config.ts when both
  // exist - it uses this file exclusively for `vitest run`/`npm test`. The
  // server.fs.allow entry and the wasm/topLevelAwait plugins therefore have
  // to be duplicated here too (see the matching entries and comments in
  // vite.config.ts, which cover `npm run dev`/`npm run build` instead).
  plugins: [inlineWasm, topLevelAwait()],
  server: {
    fs: {
      allow: ['../..'],
    },
  },
  define: {
    // Provide a build-time default for the relay WS URL so tests can verify
    // the URL is read from config (not hardcoded). In production builds this
    // is set via Vite's .env mechanism (VITE_RELAY_WS_URL).
    'import.meta.env.VITE_RELAY_WS_URL': JSON.stringify('ws://env-relay.example:7000'),
  },
  test: {
    globals: true,
    // Default stays Node so tests/smoke.test.ts's Uint8Array (built from
    // Node's `crypto` module) compares equal against plaintext encoded via
    // the same realm's TextEncoder. jsdom is opted into per-file (see
    // banner.test.tsx's `@vitest-environment jsdom` docblock) rather than
    // globally, since a jsdom realm's typed-array globals are distinct from
    // Node's and fail toEqual against Node-built Uint8Arrays despite
    // identical bytes.
  },
});
