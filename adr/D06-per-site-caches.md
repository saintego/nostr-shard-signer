# D6: Per-site caches

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changed by draft 10 (accepted 2026-12-09)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262), [decisions after C16](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7044452221)

## Decision

Each site has a **per-site store** (D2's store key) holding only that site's identities (their keys), settings (last identity used, trust choices, the entries and addresses it wrote) and **its signed marker event** (D7). The root is never cached on a site. **The cache is made in the popup** after the global sign-in and handed to the iframe: the store key and the keys of the identities paired with this site (built: `lib/siteGrant.ts`); the iframe seals them with its device secret (the popup can't use the iframe's non-extractable key). **The popup serves only after its handshake with its opener** and takes the site's origin only from that opener. **Sites with their own `clientId`:** the store key is cached encrypted with a key from the **site login key plus a device secret** (a non-extractable WebCrypto key in IndexedDB; works in the partitioned iframe of Chrome, Firefox and Safari, C8); everyday sign-in uses the site login (the site's quota) plus the device secret. In the iframe the site's Web3Auth session is restored after a reload although Chrome doesn't store its refresh cookie there (C16); **whether it survives the access token's expiry is pending**: if not, opening the cache needs the site's sign-in again after that time. **The cache is keyed by a hash of the site login's pubkey**, so two people with different logins on one browser each have their own. **Shared-sign-in sites:** the site login *is* the global login, so the store key is cached under the **device secret alone** (one cache per site: whoever uses the browser next gets it until Sign out, as with any remembered login; stated). **Sign out deletes this site's cache**, whether it comes from the widget or from the page's own logout (`NostrBridge.logout()`); other sites stay signed in. **The cache has a lifetime** (open question 1), after which the global sign-in is needed again. The global Web3Auth session is logged out right after use (D23). New device or cleared storage: one global sign-in. Safari's 7-day rule: measured in C8 (day 8).

## Update after C16

**Decided after check C16 (2026-11-20, [comment](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7044452221)), rule (B) for sites with their own `clientId`:**
- the per-site cache opens with the device secret alone for up to 7 days since the last site sign-in, then needs "Sign in again" with the site's own login;
- no 30-day global re-sign-in on these sites: the site sign-in is the protection, so the shared project counts the user (C1) only at setup, on a new device or after cleared storage;
- a "restored" site session counts only once a key call succeeds;
- a copy of the device's storage within the 7 days opens that site's identities, as on shared-sign-in sites (stated).

Shared-sign-in sites keep the 30-day lifetime. Built in #83.

**What the limits protect against (#145):** the 7 days and the 30 days are enforced by the running signer only. The cache is sealed with the device secret alone, so a copy of the device's storage opens it after those days too, and after the site's session expired. The claim is therefore: a site's store can't be opened after **Sign out on that site**, not after logout elsewhere or session expiry.

## Changes in draft 10 (accepted 2026-12-09, built)

What building v1 (#96) and its review (#135–#145) changed:

**D6 / D8 / D22 / D23 (where the global sign-in runs), replacing update 1's "always in the popup":**
- The global sign-in runs **in the widget** by default: Web3Auth's panel inside the iframe (#122). A new account, or a site the account already uses, finishes there.
- **The popup** is opened, from a click and without a second sign-in (the widget hands its login over), for everything that shows the account: Welcome back on a new site, identity choice, linking, Manage, backup, export, bringing an account over, and a link listed again (#142).
- While the widget signs in, **the root and the account are in the widget's memory**, inside the site's page. In the widget only what the site needs is kept (#138): stored keys of identities not paired with that site are dropped, link records are dropped once the sign-in's own was checked, and pointers are re-sent only from the popup.
- **D23, Web3Auth sessions:** the global sign-in's tokens (`auth_store_global:*`) can sit in **the site's partitioned storage** between the login and its end. **Every widget load** sweeps them, as the popups do (#138). C16's ~11 h bounds a leftover.
- **D22:** the widget's buttons that act on the account ("Create a new account", "Continue" with name and picture) are guarded like every other iframe prompt (#134). Every popup answers **only the document that asked**, and the sign-in popup only an answer carrying the request's nonce (#144).
