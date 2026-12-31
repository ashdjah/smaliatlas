import fs from 'node:fs';
import path from 'node:path';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';
import { hardenBuildCsp } from './scripts/csp-harden.ts';
import { capstoneWasmInline, virtualModule } from './scripts/capstone-wasm-plugin.ts';

/** Embeds the bundled demo samples so the offline single-file build can open them without network. */
function demoSamples(): Plugin {
  return virtualModule('virtual:demo-samples', 'smaliatlas-demo-samples', () => {
    const b64 = (file: string) => fs.readFileSync(path.resolve(process.cwd(), 'samples', file)).toString('base64');
    return `export const demoApkBase64 = ${JSON.stringify(b64('demo.apk'))};\nexport const demoSoBase64 = ${JSON.stringify(b64('libdemo.so'))};`;
  });
}

/** Replaces 'unsafe-inline' and the dev WebSocket sources in the production CSP with hashes of the inlined blocks. */
function cspInlineHashes(): Plugin {
  let outDir = path.resolve(process.cwd(), 'dist');
  return {
    name: 'smaliatlas-csp-inline-hashes',
    apply: 'build',
    enforce: 'post',
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir);
    },
    closeBundle() {
      const file = path.join(outDir, 'index.html');
      if (!fs.existsSync(file)) return;
      const html = fs.readFileSync(file, 'utf8');
      fs.writeFileSync(file, hardenBuildCsp(html), 'utf8');
    },
  };
}

const appVersion = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')).version as string;

export default defineConfig({
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
  },
  plugins: [react(), capstoneWasmInline(), demoSamples(), viteSingleFile({ removeViteModuleLoader: true }), cspInlineHashes()],
  server: { host: '0.0.0.0', port: 3000 },
  preview: { host: '0.0.0.0', port: 3000 },
  build: {
    target: 'es2022',
    cssCodeSplit: false,
    assetsInlineLimit: 100 * 1024 * 1024,
    chunkSizeWarningLimit: 20000,
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 60000,
  },
});
