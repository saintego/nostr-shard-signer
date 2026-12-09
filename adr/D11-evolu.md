# D11: Evolu

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

The global list, the per-site stores, labels, settings and stored identities, encrypted with keys from D2. Evolu (8.26, web 3.7, as in Evolustr) runs in the partitioned iframe and syncs from there (C8, Evolu page). **The signer's bundle needs a `base64url` encoding added to its `Buffer` polyfill** (Web3Auth's buffer@6 lacks it, and Evolu then fails to load; fix in `bunker/src/lib/bufferBase64url.ts`). Each per-site store has its own Evolu owner, but they sync from the same IP, so the relay operator can link a user's sites (claims). Relay at the start: Evolu's author's public one (wiped from time to time); later a second relay (possibly SatoshiLabs') or our own. Losing Evolu loses names and settings, never a derived identity.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D9 (bringing an account over, importing) and D11 (Evolu):** the global list's only lasting copy is on Evolu's relay, which is wiped from time to time (#137). Until an own Evolu relay (#131) is decided:
- bringing an account over **ends with a backup step**: "Back up now", or "Skip: I may lose this account";
- linking says where the link's record lives, and what a reset means: the sign-in keeps working, but the link isn't listed until that sign-in is used once.

Follow-ups: #146 (signed events in the backup), #147 (an encrypted copy of the list in the popup).
