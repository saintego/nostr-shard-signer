# D18: Availability

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

A second signer origin we control, on another host and registrar, same `signerKey`. The shared project keeps it off its allowlist until needed: **allowlist changes apply within seconds in both directions** (C2). Sites with their own `clientId` must allowlist it themselves; the docs tell them, and they decide. The bridge comes from npm (#17) or versioned copies (#18). C11 checks a service-worker cache and how a bad cached deploy is evicted. No third-party gateways.
