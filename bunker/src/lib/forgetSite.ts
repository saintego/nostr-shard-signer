// Removing a site from an identity (#303): the pairing goes (globalList), and
// so does everything the site has for that identity in the account's grants
// store: what it may do, the trust rule's records, its Activity. If the site is
// paired again, it starts like a new site.

import { deriveGrantsKey } from './derive';
import { openEvoluGrants } from './grantsStore';

/** Forgets `site` for `pubkey` in the account's grants store, opened with the account's root. */
export async function forgetSiteGrants(
  root: Uint8Array,
  site: string,
  pubkey: string
): Promise<void> {
  const key = await deriveGrantsKey(root);
  try {
    const store = await openEvoluGrants(key);
    try {
      await store.forgetSite(site, pubkey);
    } finally {
      await store.close();
    }
  } finally {
    key.fill(0);
  }
}
