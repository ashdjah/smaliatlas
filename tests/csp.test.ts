import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { hardenBuildCsp } from '../scripts/csp-harden';

function sha256(source: string): string {
  return `'sha256-${createHash('sha256').update(source, 'utf8').digest('base64')}'`;
}

function sampleHtml(): string {
  return [
    '<!doctype html><html><head>',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss: https://api.github.com https://openrouter.ai http: https:; base-uri 'none'" />`,
    '<style>body{color:red}</style><style></style>',
    '</head><body>',
    '<script type="module" crossorigin>const cmp = a < b && c > d; console.log("ok")</script>',
    '<script src="/external.js"></script>',
    '</body></html>',
  ].join('');
}

describe('production CSP hardening', () => {
  it('replaces unsafe-inline with exact hashes of the inline script and style blocks', () => {
    const html = sampleHtml();
    const out = hardenBuildCsp(html);
    const csp = /content="([^"]*)"/.exec(out)?.[1] ?? '';
    expect(csp).toContain(`script-src 'self' 'wasm-unsafe-eval' ${sha256('const cmp = a < b && c > d; console.log("ok")')}`);
    expect(csp).toContain(`style-src 'self' ${sha256('body{color:red}')}`);
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).toContain("connect-src 'self' https://api.github.com https://openrouter.ai http: https:;");
    expect(csp).not.toContain('ws:');
    expect(csp).not.toContain('wss:');
    expect(csp).toContain("base-uri 'none'");
    expect(out).toContain('<script src="/external.js"></script>');
    expect(out).toContain('const cmp = a < b && c > d; console.log("ok")');
  });

  it('throws when the CSP meta tag or an expected directive is missing', () => {
    expect(() => hardenBuildCsp('<html><head></head></html>')).toThrow(/meta tag not found/);
    const broken = sampleHtml().replace("'wasm-unsafe-eval'", "'strict-dynamic'");
    expect(() => hardenBuildCsp(broken)).toThrow(/script-src/);
    const noScript = sampleHtml().replace(/<script type="module"[\s\S]*?<\/script>/, '');
    expect(() => hardenBuildCsp(noScript)).toThrow(/No inline script/);
  });

  it('keeps the development CSP in index.html for Vite HMR (inline script and WebSocket)', () => {
    const html = readFileSync('index.html', 'utf8');
    expect(html).toMatch(/script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'/);
    expect(html).toMatch(/style-src 'self' 'unsafe-inline'/);
    expect(html).toMatch(/connect-src 'self' ws: wss: https:\/\/api\.github\.com https:\/\/openrouter\.ai http: https:/);
    expect(html).not.toContain("'sha256-");
  });
});
