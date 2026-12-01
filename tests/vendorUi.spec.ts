// The vendored @nostr-post/ui stylesheets (#174) are nostr-post's release, byte
// for byte: they match the SHA-256 sums pinned in scripts/nostr-post-ui.sha256.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url));

test('the vendored stylesheets match the pinned release', () => {
  const pinned = read('scripts/nostr-post-ui.sha256')
    .toString()
    .trim()
    .split('\n')
    .map((line) => line.split(/\s+/));
  expect(pinned.map(([, name]) => name).sort()).toEqual(['tokens.css', 'ui.css']);
  for (const [sum, name] of pinned) {
    const actual = createHash('sha256')
      .update(read(`bunker/src/vendor/nostr-post-ui/${name}`))
      .digest('hex');
    expect(actual, name).toBe(sum);
  }
  const version = read('scripts/nostr-post-ui.version').toString().trim();
  expect(read('bunker/src/vendor/nostr-post-ui/VERSION').toString()).toContain(
    `@nostr-post/ui ${version}`
  );
});
