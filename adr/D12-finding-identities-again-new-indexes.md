# D12: Finding identities again; new indexes

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

The index counter lives in **one counter event on Nostr** (published by a root-derived key, encrypted to the root), plus Evolu and the backup. The event is **published when the account is created** (so every account has a witness on relays from day one, D25) and **never published without first reading the relays' current one** (relays keep only the newest, so a lower value would replace a higher one); the signer takes the highest of these. **Only when these sources disagree or one is missing**, before using a new index *i* the signer looks on relays for events by that npub and the next few, **querying each npub separately**, and skips used ones. Identities that never published anything can't be detected that way; the spec says so. Scanning `0, 1, 2…` is a last resort. Timing and IP can still link the queried npubs (claims).

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D12 (counter):** the counter's value is **the highest readable value on any relay**, not the newest event. Before any counter write the signer reads **every** relay (not a quorum) and publishes the maximum; when the relays can't say, nothing is written and a later sign-in retries. A counter missing while the synced list knows identities is written from the list (#136, #140).
