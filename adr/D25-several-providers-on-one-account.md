# D25: Several providers on one account (update 3, review 8; #98)

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

**The first provider is primary**: the root is derived from its login, so it alone recovers everything; it can't be unlinked. **Linked providers** get an **envelope**: the root (or, for a **restricted link**, only the chosen identities' keys), the primary provider with its masked identifier and a version, under AES-GCM with `HKDF(linked login key, "…/v1/envelope")`, kept in Evolu (own owner) and in a **pointer event** (kind 30078) signed by `HKDF(linked login key, "…/v1/pointer")` at a `d` tag from `…/v1/pointer-d`. The pointer key and the envelope's owner secret are also kept under the root (global list, backup), so **unlinking works from any session**, and **the global list decides which sign-ins are linked**. **Linking** happens in the popup with both logins proven in one session, in either order; it shows the new login ("Link X account @alice?") before sealing, refuses the same login twice, a login with its own account ("has its own account" = its global list, its counter event, or events by its identities), and a login linked to another account. **Signing in** through an envelope says "This account was created with Google (a…@gmail.com)"; "Welcome back" shows "Apple was linked on <date>" for a while. A login with both an envelope and an account of its own asks which. Stored pointers are **re-sent at every global sign-in**. **Restricted links** open only their identities: they can't create, link, unlink, back up or list the rest, and sites paired through them get their own per-site store. **Grouped connections (Web3Auth's) aren't used in v1**: a group changes keys and can't be switched on later, makes the inbox a hidden door, and is only as safe as its least careful provider. **A site's own `clientId` is never an envelope holder**: it pairs (D7, D8) or protects (D26). Pointers are never signed through `window.nostr`. A login that already has its own account isn't merged in v1.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D25 (several providers):**
- A full link that opens the account but **isn't in the synced list** is listed again from the login itself (pointer key, address and owner all derive from it), and the user is told (#142).
- **Unlinking** writes the "unlinked" version as **max(record + 1, now in seconds)**, so it beats a live envelope even when the list's record is behind (#145).
