# D3: Sites with their own `clientId`

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

`globalLogin`: `offer` (default), `off` (site-only accounts only), `require`. On `off` sites, **any marker found** ("a note was found") leads to an offer of the global sign-in.
