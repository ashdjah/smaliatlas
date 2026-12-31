/**
 * Build-time CSP hardening for the single-file production bundle.
 *
 * The source index.html keeps `'unsafe-inline'` for scripts and styles plus
 * `ws:`/`wss:` because the Vite dev server injects inline HMR code. In the
 * production build every script and style is an inline block with a known
 * body, so this helper replaces `'unsafe-inline'` with exact SHA-256 hashes
 * of those blocks and drops the dev-only WebSocket sources. `http:`/`https:`
 * in `connect-src` stay because the optional local AI provider can target
 * any user-entered loopback, `.local` or private-network address, which a
 * static CSP host list cannot enumerate.
 */
import { createHash } from 'node:crypto';

const CSP_META_RE = /<meta\b[^>]*http-equiv=["']Content-Security-Policy["'][^>]*>/i;
const CSP_CONTENT_RE = /(\bcontent=(["']))([\s\S]*?)\2/i;
const SCRIPT_RE = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const STYLE_RE = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;

const SCRIPT_SRC_OLD = "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'";
const STYLE_SRC_OLD = "style-src 'self' 'unsafe-inline'";
const CONNECT_SRC_OLD = "connect-src 'self' ws: wss: https://api.github.com https://openrouter.ai http: https:";
const CONNECT_SRC_NEW = "connect-src 'self' https://api.github.com https://openrouter.ai http: https:";

function inlineSha256(source: string): string {
  return `'sha256-${createHash('sha256').update(source, 'utf8').digest('base64')}'`;
}

/** Returns the HTML with a hash-based production CSP; throws when the CSP shape is unexpected. */
export function hardenBuildCsp(html: string): string {
  const meta = CSP_META_RE.exec(html);
  if (!meta) throw new Error('Content-Security-Policy meta tag not found');
  const contentMatch = CSP_CONTENT_RE.exec(meta[0]);
  if (!contentMatch) throw new Error('Content-Security-Policy content attribute not found');
  const csp = contentMatch[3];
  if (!csp.includes(SCRIPT_SRC_OLD)) throw new Error('Unexpected script-src directive in CSP');
  if (!csp.includes(STYLE_SRC_OLD)) throw new Error('Unexpected style-src directive in CSP');
  if (!csp.includes(CONNECT_SRC_OLD)) throw new Error('Unexpected connect-src directive in CSP');

  const scriptHashes: string[] = [];
  for (const match of html.matchAll(SCRIPT_RE)) {
    const attrs = match[1];
    const body = match[2];
    if (/\bsrc\s*=/i.test(attrs) || body.length === 0) continue;
    scriptHashes.push(inlineSha256(body));
  }
  const styleHashes: string[] = [];
  for (const match of html.matchAll(STYLE_RE)) {
    if (match[1].length > 0) styleHashes.push(inlineSha256(match[1]));
  }
  if (scriptHashes.length === 0) throw new Error('No inline script found to hash for the CSP');

  const scriptSrc = ["script-src 'self' 'wasm-unsafe-eval'", ...scriptHashes].join(' ');
  const styleSrc = ["style-src 'self'", ...styleHashes].join(' ');
  const hardened = csp
    .replace(SCRIPT_SRC_OLD, scriptSrc)
    .replace(STYLE_SRC_OLD, styleSrc)
    .replace(CONNECT_SRC_OLD, CONNECT_SRC_NEW);
  if (hardened.includes("'unsafe-inline'")) throw new Error('unsafe-inline survived CSP hardening');
  const nextMeta = meta[0].replace(contentMatch[0], `${contentMatch[1]}${hardened}${contentMatch[2]}`);
  return html.replace(meta[0], nextMeta);
}
