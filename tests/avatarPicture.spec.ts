// The avatar without a working picture (#314): the initial or a person icon,
// never the browser's broken image; and when a picture is tried again.
import type { FrameLocator, Page } from '@playwright/test';
import { finalizeEvent } from 'nostr-tools/pure';
import {
  initialOf,
  mayLoad,
  pictureUrl,
  RETRY_AFTER_MS,
} from '../bunker/src/lib/profilePicture.ts';
import { expect, panelReady, SHARED_SIGN_IN, test } from './fixtures.js';
import { signInShared } from './signInShared.ts';

test('only https pictures', () => {
  expect(pictureUrl('https://pics.test/a.png')).toBe('https://pics.test/a.png');
  for (const bad of [undefined, '', 'http://pics.test/a.png', 'data:image/png;base64,AA', 'a.png'])
    expect(pictureUrl(bad)).toBeNull();
});

test('the initial: a letter or digit, else none', () => {
  expect(initialOf(' élodie')).toBe('É');
  expect(initialOf('7up')).toBe('7');
  for (const none of [undefined, '', '  ', '🙂 Ann', '<b>']) expect(initialOf(none)).toBeNull();
});

test('a failed picture waits before the next try', () => {
  expect(mayLoad(undefined, 5)).toBe(true);
  expect(mayLoad(1000, 1000 + RETRY_AFTER_MS - 1)).toBe(false);
  expect(mayLoad(1000, 1000 + RETRY_AFTER_MS)).toBe(true);
});

test.describe('in the widget', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');
  test.use({ fakeRelays: true });

  const key = Buffer.from('11'.repeat(32), 'hex');
  const PICTURE = 'https://pics.test/me.png';
  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
    'base64'
  );

  /** Puts the user's profile on the test's relay. */
  const publish = (page: Page, profile: object) => {
    const content = JSON.stringify(profile);
    const event = finalizeEvent({ kind: 0, created_at: 1700000000, tags: [], content }, key);
    return page.evaluate(
      (e) =>
        new Promise<void>((resolve) => {
          const ws = new WebSocket('wss://relay.test');
          ws.onopen = () => ws.send(JSON.stringify(['EVENT', e]));
          ws.onmessage = () => resolve();
        }),
      event
    );
  };
  const photo = (signer: FrameLocator) => signer.locator('.avatar-photo');

  test('a picture that fails shows the initial; back online it is tried again', async ({
    context,
    page,
    pages,
  }) => {
    let works = false;
    const referrers: (string | undefined)[] = [];
    await context.route(PICTURE, (route) => {
      referrers.push(route.request().headers().referer);
      return works ? route.fulfill({ contentType: 'image/png', body: png }) : route.abort();
    });
    await publish(page, { name: 'ada', picture: PICTURE });
    const signer = await signInShared({ context, page, pages }, key);
    await expect(signer.locator('.avatar-picture')).toHaveText('A');
    await expect.poll(() => referrers.length).toBe(1);
    await expect(photo(signer)).toHaveCount(0);
    // Opening and closing the panel doesn't ask the host again.
    await signer.locator('#view-avatar').click();
    await panelReady(page);
    await signer.getByRole('button', { name: 'Close' }).click();
    await expect(signer.locator('.avatar-picture')).toHaveText('A');
    expect(referrers).toHaveLength(1);

    works = true;
    await signer.locator('#view-avatar').evaluate(() => window.dispatchEvent(new Event('online')));
    await expect(photo(signer)).toHaveAttribute('data-loaded', 'true');
    await expect(photo(signer)).toBeVisible();
    expect(referrers).toEqual([undefined, undefined]); // the host doesn't learn the site
  });

  test('no name and no picture: a person icon, and nothing from another site', async ({
    context,
    page,
    pages,
  }) => {
    const images: string[] = [];
    page.on('request', (r) => r.resourceType() === 'image' && images.push(r.url()));
    const signer = await signInShared({ context, page, pages }, key);
    await expect(signer.locator('.avatar-picture svg')).toBeVisible();
    expect(images.filter((u) => /^https?:/.test(u))).toEqual([]);
  });
});
