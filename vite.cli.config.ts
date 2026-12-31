import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { defineConfig } from 'vite';
import { capstoneWasmInline } from './scripts/capstone-wasm-plugin.ts';

const appVersion = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')).version as string;
const nodeBuiltins = new Set([...builtinModules, ...builtinModules.map((name) => `node:${name}`)]);

/**
 * Bundles the CLI entry with the same inlined Capstone WASM as the web app.
 * Node built-ins and `@alexaltea/capstone-js` stay external: the package is a
 * CommonJS dependency that loads its Node helpers with `require`.
 */
export default defineConfig({
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
  },
  plugins: [capstoneWasmInline()],
  publicDir: false,
  build: {
    target: 'node20',
    outDir: 'dist-cli',
    emptyOutDir: true,
    minify: false,
    lib: {
      entry: path.resolve(process.cwd(), 'scripts/smaliatlas-cli.ts'),
      formats: ['es'],
      fileName: () => 'smaliatlas-cli.mjs',
    },
    rollupOptions: {
      external: (id) => id.startsWith('node:') || nodeBuiltins.has(id)
        || id === '@alexaltea/capstone-js' || id.startsWith('@alexaltea/capstone-js/'),
    },
  },
});
