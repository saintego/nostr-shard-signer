// The vendored @stufftr/ui stylesheets (#174) are the kit's release, byte
// for byte: they match the SHA-256 sums pinned in scripts/stufftr-ui.sha256.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url));

test('the vendored stylesheets match the pinned release', () => {
  const pinned = read('scripts/stufftr-ui.sha256')
    .toString()
    .trim()
    .split('\n')
    .map((line) => line.split(/\s+/));
  expect(pinned.map(([, name]) => name).sort()).toEqual(['tokens.css', 'ui.css']);
  for (const [sum, name] of pinned) {
    const actual = createHash('sha256')
      .update(read(`bunker/src/vendor/stufftr-ui/${name}`))
      .digest('hex');
    expect(actual, name).toBe(sum);
  }
  const version = read('scripts/stufftr-ui.version').toString().trim();
  expect(read('bunker/src/vendor/stufftr-ui/VERSION').toString()).toContain(
    `@stufftr/ui ${version}`
  );
});
