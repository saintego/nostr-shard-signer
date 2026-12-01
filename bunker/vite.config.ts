import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import stdLibBrowser from "node-stdlib-browser";
import type { Plugin } from "vite";

// Web3Auth v10 pre-bundles readable-stream and ships its own CJS→ESM process
// polyfill as a lazy factory (Kc/similar).  That factory returns the *module
// namespace* { default, process } rather than the process object itself, so
// `t = factory()` gives an object where `t.nextTick` is undefined even though
// `t.process.nextTick` exists.  This plugin finds that namespace construction
// in every output chunk and adds the missing `.nextTick` alias.
//
// NOTE: since the upgrade to Web3Auth v11 this pattern no longer occurs in the
// build output, so the plugin is currently a no-op (Web3Auth init verified
// working without it). Kept as a safety net; remove once social login has been
// confirmed working on v11 in production.
const patchProcessNs: Plugin = {
  name: "patch-process-namespace-nexttick",
  renderChunk(code: string) {
    // Pattern: ns.default=proc,ns.process=proc})(arg)),arg}
    // i.e. the last two lines of the IIFE that builds the module namespace and
    // the closing of the outer lazy-init wrapper.
    const fixed = code.replace(
      /(\w+)\.default=(\w+),\1\.process=\2\}\)\((\w+)\)\),\3\}/g,
      (_, ns, proc, arg) =>
        `${ns}.default=${proc},${ns}.process=${proc},${ns}.nextTick=${proc}.nextTick})(${arg})),${arg}}`,
    );
    if (fixed !== code) {
      return { code: fixed, map: null };
    }
    return null;
  },
};

// readable-stream@4 (inside @web3auth/auth) does `require('process/')`. The
// polyfill plugin aliases `process` to node-stdlib-browser's `proxy/process`,
// and with the trailing slash that names its directory, which Rolldown (Vite 8)
// can't load (#183). An exact alias for `process/` must come before the
// plugin's: Vite puts aliases from a plugin's config() in front of earlier ones,
// so this plugin comes after nodePolyfills. Dev's dependency pre-bundling gets
// the same through rolldownOptions (Vite 7 used an esbuild resolver).
const processFile = `${stdLibBrowser.process}.js`;
const processTrailingSlash: Plugin = {
  name: "process-trailing-slash",
  config: () => ({ resolve: { alias: [{ find: /^process\/$/, replacement: processFile }] } }),
};
const processTrailingSlashDeps = {
  name: "process-trailing-slash-deps",
  resolveId: (id: string) => (id === "process/" ? processFile : null),
};

// The path the signer is served under. The hosted signer has its own origin
// (#60: https://signer.shardsigner.com, built with SIGNER_BASE=/); the PR
// preview, the tests and self-hosted copies (vercel.json) keep it under
// /nostr-shard-signer/ next to other pages.
export default defineConfig({
  base: process.env.SIGNER_BASE || "/nostr-shard-signer/",
  plugins: [
    react(),
    nodePolyfills({
      // Still required on Web3Auth v11: its bundled connectors (MetaMask mobile,
      // Solana, WalletConnect) call the global `Buffer` without a typeof guard,
      // so the `Buffer`/`global` globals below must stay.
      //
      // protocolImports: polyfill node:process, node:stream etc. used by
      // Web3Auth v10's internal auth-adapter streams (avoids nextTick errors)
      protocolImports: true,
      include: ["buffer", "process", "stream", "util", "events"],
      // Don't inject a process module variable globally — readable-stream inside
      // Web3Auth uses its own embedded factory (Kc/similar) that bypasses
      // Rollup's inject; relying on globalThis.process from index.html is safer.
      globals: { Buffer: true, process: false, global: true },
    }),
    patchProcessNs,
    processTrailingSlash, // after nodePolyfills: see above
  ],
  optimizeDeps: {
    // Evolu's SQLite: served as is, with its wasm file.
    exclude: ["@evolu/sqlite-wasm"],
    rolldownOptions: { plugins: [processTrailingSlashDeps] },
  },
  // The test build of the whole sign-in (#127): Web3Auth replaced by a fake
  // that draws its panel as DOM and returns a fixed login. Never in a release.
  resolve: {
    alias: [
      ...(process.env.VITE_FAKE_W3A === "1"
        ? [
            {
              find: "@web3auth/modal",
              replacement: new URL("./src/testing/fakeWeb3Auth.ts", import.meta.url).pathname,
            },
          ]
        : []),
    ],
  },
  // Evolu's database runs in ES module workers.
  worker: { format: "es" },
  build: {
    outDir: "dist",
    sourcemap: false,
    rolldownOptions: {
      // The signer, the /restore page (#87), and a self-test page built with
      // the same setup (#86).
      input: { main: "index.html", restore: "restore.html", selftest: "selftest.html" },
    },
  },
});
