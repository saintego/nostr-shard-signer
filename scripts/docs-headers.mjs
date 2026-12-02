// After the docs build (#133): the site loads nothing from other sites, and
// Cloudflare Pages serves it with a strict CSP. The docs site shares cookie
// scope with the signer (signer.shardsigner.com), so no third-party scripts,
// styles, fonts or frames: this fails the build if a page or asset refers to
// another host. VitePress's inline scripts (its dark-mode switch) are allowed
// by their hashes.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../docs/.vitepress/dist', import.meta.url));
const files = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : [p];
  });

const all = files(dist);
const html = all.filter((f) => f.endsWith('.html'));
const hashes = new Set();
const problems = [];
for (const f of html) {
  const text = readFileSync(f, 'utf8');
  for (const m of text.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)) {
    const body = m[1] ?? '';
    if (body.trim()) hashes.add(`'sha256-${createHash('sha256').update(body).digest('base64')}'`);
  }
  // Loaded resources must be local; plain links (<a href>) may go anywhere.
  for (const m of text.matchAll(
    /<(script|link|img|iframe|source|video|audio)\b[^>]*\b(src|href)="(https?:)?\/\/[^"]*"/g
  ))
    if (!(m[1] === 'link' && /rel="(?:me|author|license|canonical)"/.test(m[0])))
      problems.push(`${f}: ${m[0].slice(0, 120)}`);
}
// Stylesheets: what they load. Scripts aren't scanned (a URL in code isn't a
// request; VitePress names an icon service it uses only for icons it doesn't
// ship): the CSP below keeps scripts from loading anything elsewhere.
for (const f of all.filter((f) => f.endsWith('.css'))) {
  const text = readFileSync(f, 'utf8');
  for (const m of text.matchAll(
    /@import\s+url\(["']?https?:|url\(["']?https?:\/\/(?!www\.w3\.org)[^)"']+/g
  ))
    problems.push(`${f}: ${m[0].slice(0, 120)}`);
}
if (problems.length) {
  console.error(`The docs load resources from other sites (#133):\n${problems.join('\n')}`);
  process.exit(1);
}

const csp = [
  "default-src 'self'",
  `script-src 'self' ${[...hashes].join(' ')}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');
writeFileSync(
  join(dist, '_headers'),
  `/*
  Content-Security-Policy: ${csp}
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
`
);
console.log(
  `docs: ${html.length} pages, nothing from other sites; _headers with ${hashes.size} inline script hash(es)`
);
