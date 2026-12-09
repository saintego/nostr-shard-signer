# D4: Shared-sign-in sites (#56)

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

Every account is global; identity 0 derived. Pages without a `clientId` get shared sign-in unless they set `nostrOnly: true` (#64, option B, in the changelog). Abusive sites can be blocked (#65). An occasional, dismissible **"Support the free sign-in"** notice (Geyser).

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**Registrar (D4):**
- `/register` needs a signature of the npub;
- it refuses (503) while Web3Auth's settings can't be read, except with `ALLOW_UNCHECKED`;
- each challenge is one-time and can't be replaced;
- a project owner names registrants with allowlist entries `https://<npub>.nostr-registrant.invalid`, which can take a claim over (#68, #145).
