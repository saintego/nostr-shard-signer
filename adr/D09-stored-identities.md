# D9: Stored identities

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

Kept in Evolu under the global list's keys. Importing warns "one more place holds this key". **Brought-over and imported identities are marked "used elsewhere" from the start.** Bringing a site-only account under the global account keeps the site's owner's old access (stated); on that account's own site the cache is skipped.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D9 (bringing an account over, importing) and D11 (Evolu):** the global list's only lasting copy is on Evolu's relay, which is wiped from time to time (#137). Until an own Evolu relay (#131) is decided:
- bringing an account over **ends with a backup step**: "Back up now", or "Skip: I may lose this account";
- linking says where the link's record lives, and what a reset means: the sign-in keeps working, but the link isn't listed until that sign-in is used once.

Follow-ups: #146 (signed events in the backup), #147 (an encrypted copy of the list in the popup).
