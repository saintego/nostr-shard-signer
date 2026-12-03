// Welcome back's identity list (#250): taller than its max height, it scrolls;
// its items keep their height, so a button never runs over the next divider.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';

const src = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bunker', 'src');
const css = [
  'vendor/nostr-post-ui/tokens.css',
  'vendor/nostr-post-ui/ui.css',
  'components/WelcomeBack.css',
]
  .map((f) => readFileSync(path.join(src, f), 'utf8'))
  .join('\n');

const used =
  '<span>Used on 1g1bhdpka95dvsikyom4cacqoe5ddyakr8r3i9f9e9pt86kzq3pr-493.nsite.lol</span>';
const item = (n) => `<li class="np-list-item welcome-item">
  <div class="welcome-identity"><strong>Identity ${n}</strong>${used.repeat(4)}</div>
  <div class="welcome-actions"><button class="np-button np-outlined">Pair with this site</button></div>
</li>`;

test("a long identity list scrolls; no item's button runs into the next item", async ({ page }) => {
  await page.setContent(
    `<style>${css}</style><div class="welcome-back" style="width: 400px">
      <ul class="welcome-list">${[1, 2, 3].map(item).join('')}</ul></div>`
  );
  const overlaps = await page.evaluate(() => {
    const items = [...document.querySelectorAll('.welcome-item')];
    return items
      .slice(0, -1)
      .map(
        (li, i) =>
          li.querySelector('button').getBoundingClientRect().bottom -
          items[i + 1].getBoundingClientRect().top
      );
  });
  for (const px of overlaps) expect(px).toBeLessThanOrEqual(0);
  const list = page.locator('.welcome-list');
  expect(await list.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
});
