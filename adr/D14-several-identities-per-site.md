# D14: Several identities per site

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

Switching in the widget; apps see `onAuthChange`. Each request is bound to the identity active when it arrived. `sign_event` with a `pubkey` that isn't that identity is rejected (an empty `pubkey` is fine). A one-line warning: the site can link the identities it sees together.
