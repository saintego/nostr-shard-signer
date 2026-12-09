# D20: Amber and extension users

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

As today, plus Evolustr app keys (signer passkey) and **synced settings in v1**: trust choices (Trusted, Ask), last-writer and added-entry records, and allowed apps, kept in Evolu under a key `HKDF(M, "nostr-shard-signer/v1/settings")` from their Evolustr master secret (unlocked with the signer passkey, so no extra prompt once Evolustr is set up; without a passkey, settings stay on the device as today). Passkey PRF works in the browsers these users have (C20; D17's passkey rules apply). **The trust rule is a courtesy check, not a protection** (update 2): the bridge sends their requests through the iframe first, and the signer can add a prompt before the extension's own; but the page owns its JavaScript and can call the extension directly. It can only add prompts, never skip the extension's own. **Two choices are open on #88:** the bridge protocol change for the courtesy check, and where the settings key comes from (the vendored Evolustr doesn't expose M; proposed: `HKDF(the signer's own Evolustr app key, "…/v1/settings")`, which is derived from M, needs no Evolustr change and no extra prompt). Stored accounts for them stay in v2.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**Evolustr (D20):** with `relayQuorum`, Evolustr uses the quorum **only for reads that find a vault**. "No vault yet" needs every relay to answer or refuse the connection, and every write (first use, "Add a passkey", healing, rotation) reads every relay first (evolustr #62, #135).
