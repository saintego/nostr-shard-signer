// Extension users (#205): the extension signs Evolustr vault events, not the
// signer, so the profile panel warns them that the signer can't ask first.
import { test, expect, BUNKER, LOCAL_APP, bridgePage, waitForAuth } from './fixtures.js';

test.describe('signed in with an extension', () => {
  test.withExtension();

  test('the profile panel warns that the extension decides on vault events', async ({
    page,
    pages,
  }) => {
    pages.set('/', bridgePage);
    await page.goto(LOCAL_APP + '/');
    await page.evaluate((bunkerOrigin) => NostrBridge.init({ bunkerOrigin }), BUNKER);
    await waitForAuth(page, true);
    const signer = page.frameLocator('#nostr-signer-iframe');
    // The extension's panel has no tabs: App data keys is on it.
    await signer.getByRole('button', { name: /Open Nostr profile/ }).click();
    await expect(
      signer.getByText(/Your extension signs for this site, not this signer/)
    ).toBeVisible();
  });
});
