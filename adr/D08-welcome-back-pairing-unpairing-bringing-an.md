# D8: Welcome back, pairing, unpairing, bringing an account over

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

**In the signer's popup**, right after the global sign-in (update 1), never in the iframe: the user's identities with where each was created and which sites it's paired with (the global list, readable only with the root), **"Use on <site>"** or **"Pair with <site>"**, **"Create a new identity"**, **"Back up your account"** (D10), and **"Manage"**: **"Unpair"** (removes an identity from a site, or leaves the global account on that site; on own-`clientId` sites writes the "unpaired" version, D7), linked sign-ins with **"Link another sign-in"** and **"Unlink"** (D25). A first sign-in skips it and gets identity 0. The iframe shows only the identities paired with its site (D14). "Already have a Nostr account from another site?" leads there too. **Bringing a site-only account to other sites:** once, on its own site, "Use this account on other sites" makes it a stored identity (D9). Linking it from another site with that site's `clientId` isn't offered in v1. Built for shared-sign-in sites (#84).

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D6 / D8 / D22 / D23 (where the global sign-in runs), replacing update 1's "always in the popup":**
- The global sign-in runs **in the widget** by default: Web3Auth's panel inside the iframe (#122). A new account, or a site the account already uses, finishes there.
- **The popup** is opened, from a click and without a second sign-in (the widget hands its login over), for everything that shows the account: Welcome back on a new site, identity choice, linking, Manage, backup, export, bringing an account over, and a link listed again (#142).
- While the widget signs in, **the root and the account are in the widget's memory**, inside the site's page. In the widget only what the site needs is kept (#138): stored keys of identities not paired with that site are dropped, link records are dropped once the sign-in's own was checked, and pointers are re-sent only from the popup.
- **D23, Web3Auth sessions:** the global sign-in's tokens (`auth_store_global:*`) can sit in **the site's partitioned storage** between the login and its end. **Every widget load** sweeps them, as the popups do (#138). C16's ~11 h bounds a leftover.
- **D22:** the widget's buttons that act on the account ("Create a new account", "Continue" with name and picture) are guarded like every other iframe prompt (#134). Every popup answers **only the document that asked**, and the sign-in popup only an answer carrying the request's nonce (#144).

**D8 (Welcome back), a new account is decided on evidence (#136):** an account is **new** only when the lookup found nothing (D5), or when the global list is empty **and synced**, the relays answered without a counter, and nothing was found by identity 0. Otherwise it's a returning account:
- **its list missing, and the counter says it only ever had identity 0:** identity 0 is used again without a question;
- **several identities, or relays that can't say:** Welcome back, with "Your list of identities couldn't be found…" when the list is missing.

The sign-in account's name and picture are offered **only when the identity has no profile at all on relays that answered**, and never published over an existing one.
