# D22: Sensitive UI

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

Building on #62 (PR #70): **every signer popup opens with `'_blank'`** (no name), never with `noopener`; only the iframe keeps its reference (C21). **The global sign-in, "Welcome back", identity choice, "Pair", "Create a new identity", linking** and **managing** (unpairing, unlinking, bringing an account over, importing, exporting, the backup and clearing "used elsewhere") run in the signer's popup (update 1), whose buttons need no click guard (no page can frame it). **Restore and master-key import only at `<signer origin>/restore`, opened by the user** (D10). The iframe keeps the identity switcher (paired identities only) and Settings, with guarded buttons. **Every iframe view showing identities has a fixed height and scrolls inside**; its `RESIZE` never depends on that data.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D6 / D8 / D22 / D23 (where the global sign-in runs), replacing update 1's "always in the popup":**
- The global sign-in runs **in the widget** by default: Web3Auth's panel inside the iframe (#122). A new account, or a site the account already uses, finishes there.
- **The popup** is opened, from a click and without a second sign-in (the widget hands its login over), for everything that shows the account: Welcome back on a new site, identity choice, linking, Manage, backup, export, bringing an account over, and a link listed again (#142).
- While the widget signs in, **the root and the account are in the widget's memory**, inside the site's page. In the widget only what the site needs is kept (#138): stored keys of identities not paired with that site are dropped, link records are dropped once the sign-in's own was checked, and pointers are re-sent only from the popup.
- **D23, Web3Auth sessions:** the global sign-in's tokens (`auth_store_global:*`) can sit in **the site's partitioned storage** between the login and its end. **Every widget load** sweeps them, as the popups do (#138). C16's ~11 h bounds a leftover.
- **D22:** the widget's buttons that act on the account ("Create a new account", "Continue" with name and picture) are guarded like every other iframe prompt (#134). Every popup answers **only the document that asked**, and the sign-in popup only an answer carrying the request's nonce (#144).
