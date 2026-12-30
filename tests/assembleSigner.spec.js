// The signer's origin serves the signer and nothing else (#60): every script
// there can read its storage. scripts/assemble-signer.sh's output, checked.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

const files = (dir, base = dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = path.join(dir, name);
    return statSync(p).isDirectory() ? files(p, base) : [path.relative(base, p)];
  });

test("the signer's output holds only the signer, /restore, their assets, the bridges and _headers", () => {
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'signer-')), 'out');
  try {
    execFileSync('scripts/assemble-signer.sh', [out], { cwd: root });
    const found = files(out);
    const outside = found.filter(
      (f) =>
        !['signer.html', 'restore/index.html', 'nostr-bridge.js', '_headers'].includes(f) &&
        !f.startsWith('assets/') &&
        !/^v\/\d+\.\d+\.\d+[^/]*\/nostr-bridge\.js$/.test(f)
    );
    expect(outside).toEqual([]);
    expect(found).toContain('signer.html');
    expect(found).toContain('restore/index.html');
    // Only hosted releases (#18): 0.1.1 is kept for the tests.
    const versions = JSON.parse(readFileSync(path.join(root, 'bridgeVersions/versions.json')));
    expect(found.filter((f) => f.startsWith('v/')).sort()).toEqual(
      Object.keys(versions)
        .filter((v) => versions[v].hosted)
        .map((v) => `v/${v}/nostr-bridge.js`)
        .sort()
    );
    const headers = readFileSync(path.join(out, '_headers'), 'utf8');
    expect(headers).toContain('X-Content-Type-Options: nosniff');
    expect(headers).toContain('Strict-Transport-Security:');
    expect(headers).toMatch(
      /^\/v\/\*\n {2}Access-Control-Allow-Origin: \*\n {2}Cache-Control: .*immutable/m
    );
    expect(headers).not.toMatch(/frame-ancestors|X-Frame-Options|Cross-Origin-Opener-Policy/i);
  } finally {
    rmSync(path.dirname(out), { recursive: true, force: true });
  }
});

test('the hosted site carries no signer (#60)', () => {
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'site-')), 'out');
  try {
    execFileSync('scripts/assemble-site.sh', [out], { cwd: root });
    const found = files(out);
    expect(
      found.filter(
        (f) => f === 'signer.html' || f.startsWith('assets/') || f.startsWith('restore/')
      )
    ).toEqual([]);
    expect(found).toContain('portal/index.html');
    expect(found).toContain('portal/portal.js');
    expect(found).toContain('portal/portal.css');
  } finally {
    rmSync(path.dirname(out), { recursive: true, force: true });
  }
});
