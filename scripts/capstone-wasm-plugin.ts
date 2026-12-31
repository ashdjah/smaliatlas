import fs from 'node:fs';
import path from 'node:path';
import type { Plugin } from 'vite';

/** Vite plugin helper that serves a virtual module with generated text. */
export function virtualModule(id: string, name: string, load: () => string): Plugin {
  const resolved = '\0' + id;
  return {
    name,
    resolveId(source) {
      if (source === id) return resolved;
      return null;
    },
    load(source) {
      if (source !== resolved) return null;
      return load();
    },
  };
}

/**
 * Inlines Capstone's WebAssembly binary as base64 so the production build is a
 * single offline file (or a single CLI bundle). The wasm comes from
 * @alexaltea/capstone-js (BSD-3-Clause, Capstone 5.0.9).
 */
export function capstoneWasmInline(): Plugin {
  return virtualModule('virtual:capstone-wasm', 'smaliatlas-capstone-wasm-inline', () => {
    const wasmPath = path.resolve(process.cwd(), 'node_modules/@alexaltea/capstone-js/dist/capstone.wasm');
    return `export default ${JSON.stringify(fs.readFileSync(wasmPath).toString('base64'))};`;
  });
}
