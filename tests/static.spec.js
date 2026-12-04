// Static checks of the pages served from the signer's origin (examples/,
// portal/). A script there runs with access to the signer's keys and sessions,
// so no page may load script from a URL the visitor can influence (#58).

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pages = ['examples', 'portal'].flatMap((dir) =>
  readdirSync(path.join(root, dir))
    .filter((f) => /\.(html|js)$/.test(f))
    .map((f) => path.join(dir, f))
);

// `.src = <not a string literal>` or setAttribute("src", <not a string literal>).
// Reviewed lines carry a `// static-src-ok` comment.
const dynamicSrc = [
  /\.src\s*=(?!=)(?!\s*["'`][^"'`$]*["'`]\s*;?\s*(\/\/.*)?$)/,
  /setAttribute\(\s*["']src["']\s*,(?!\s*["'][^"']*["']\s*\))/,
];

test("pages on the signer's origin don't build script URLs at runtime", () => {
  expect(pages.length).toBeGreaterThan(0);
  const offenders = [];
  for (const file of pages) {
    readFileSync(path.join(root, file), 'utf8')
      .split('\n')
      .forEach((line, i) => {
        if (line.includes('static-src-ok')) return;
        if (dynamicSrc.some((re) => re.test(line)))
          offenders.push(`${file}:${i + 1}: ${line.trim()}`);
      });
  }
  expect(offenders, 'review these lines, then mark them // static-src-ok').toEqual([]);
});

// Signer popups must be unnamed (#77): the page that embeds the signer counts
// as "familiar with" a window the signer's iframe opened, so it could find a
// named popup with window.open("", name) and navigate it to a look-alike page.
test('the signer opens its windows without a name', () => {
  const files = ['nostr-bridge.js'];
  const walk = (dir) => {
    for (const e of readdirSync(path.join(root, dir), { withFileTypes: true })) {
      const rel = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name !== 'vendor') walk(rel);
      } else if (/\.(ts|tsx|js)$/.test(e.name)) files.push(rel);
    }
  };
  walk('bunker/src');
  const offenders = [];
  for (const file of files) {
    readFileSync(path.join(root, file), 'utf8')
      .split('\n')
      .forEach((line, i) => {
        if (line.trim().startsWith('//')) return;
        const m = line.match(/window\.open\(([^,)]*)(?:,\s*([^,)]*))?/);
        if (m && m[2] !== undefined && m[2].trim() !== "'_blank'" && m[2].trim() !== '"_blank"')
          offenders.push(`${file}:${i + 1}: ${line.trim()}`);
      });
  }
  expect(offenders).toEqual([]);
});

// Unlayered rules beat @nostr-post/ui's layered primitives whatever their
// specificity, so a bare `* { margin: 0; padding: 0 }` stripped every badge and
// small button (#107). The reset lives in `@layer reset`, ordered under `np`.
test("the base reset sits under nostr-post's layers", () => {
  const html = readFileSync(path.join(root, 'bunker/index.html'), 'utf8');
  const order = html.indexOf('@layer reset, np;');
  expect(order).toBeGreaterThan(0);
  expect(order).toBeLessThan(html.indexOf('</head>'));
  expect(readFileSync(path.join(root, 'bunker/src/reset.css'), 'utf8')).toMatch(
    /@layer reset\s*\{/
  );
  const src = path.join(root, 'bunker/src');
  const sheets = readdirSync(src, { recursive: true }).filter(
    (f) => f.endsWith('.css') && !f.startsWith('vendor') && f !== 'reset.css'
  );
  expect(sheets).toContain('styles.css');
  for (const f of sheets)
    expect(readFileSync(path.join(src, f), 'utf8'), f).not.toMatch(
      /^\s*\*\s*,?[^{]*\{[^}]*padding:\s*0/m
    );
});

// Web3Auth's container stays in the sign-in window after its panel closes:
// pinned over the window all the time, it swallowed every tap (#125).
test("the window pins Web3Auth's container only while a login is open", () => {
  const css = readFileSync(path.join(root, 'bunker/src/components/GlobalSignInPopup.css'), 'utf8');
  expect(css).toContain('body.popup-page.w3a-open #w3a-parent-container');
  expect(css).not.toMatch(/body\.popup-page #w3a-parent-container/);
});
