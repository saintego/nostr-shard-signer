# D13: Trust rule (fix for #61)

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changed by draft 10 (accepted 2026-12-09)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

A site signs **without asking** only when the kind is on the **auto-approve allowlist** (open question 3) and: nothing exists yet at that address; or **the event now on the relays is the one this site signed last** and the change isn't one of the cases below; or, for **low-harm kinds only** (e.g. bookmarks), the replacement has identical content and only adds `p`, `e`, `a`, `t`, `r` or `word` tags. **NIP-51 lists:** silent only for **additions** and for **removals of entries this site added itself**; an entry counts as added by a site **only if it wasn't already in the list** when the site added it. **Private entries** (encrypted in the list's content) are compared too: the signer **decrypts the old and new content**; if it can't decrypt either, the change asks. Any other removal asks, even when this site wrote last. **Mute lists (10000), block lists and follow sets** never use the additive rule: changes ask. **An `expiration` tag on any replaceable or addressable event always asks.** **Always ask:** deletes, profile, follows, relay lists, relay auth (22242), Blossom auth (24242), NIP-98 except plain nostr.build uploads, unknown kinds. **Kind 62 (request to vanish)** gets its own warning: "asks relays to delete everything this identity published, including your app data stored with Evolustr, on every site that uses it". **Events dated more than a few minutes in the future are refused.** (If another signer already put a future-dated Evolustr vault on relays, Evolustr's next update is refused too; Evolustr reports that plainly, saintego/evolustr#56.) Relays checked include the identity's NIP-65 relays; no answer means "exists". Identities marked **"used elsewhere"** (exported, brought over, imported) ask for any change to replaceable data on every site; **the user can clear the mark, only in the signer's popup, with a warning.** The user's "Trusted" choice is a guarded click (#62) in the widget's Settings. **Records:** derived and stored identities keep last-writer and added-entry records in the per-site store; site-only accounts in the site's own storage, on that device only; Amber and extension users in their synced settings (D20). The user can change the behaviour per identity and site (Trusted, Ask).

## Changes in draft 10 (accepted 2026-12-09, built)

What building v1 (#96) and its review (#135–#145) changed:

**D13 (trust rule):**
- **"Nothing exists"** needs two relays answering without the event; unreachable relays mean "exists" and the request asks (#141).
- **Deletions by event id** (`e` tags) are looked up, and refused when a target is an Evolustr vault, as by address (#143).
- **"Used elsewhere" (decided in chat):** identities opened by a **restricted link** (D25) count as used elsewhere, so rewrites of their replaceable data **and lists** ask. The flag now travels with the site's grant to every site, also for exported, imported and brought-over identities (before, only bringing over set it, and only on that site).
