# D19: Native apps

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

The spec is implementation-independent; a native signer (#74) follows later. Not supported: the signer in a service worker or an app's WebView. A native app with its own `clientId` is that app's site-only account. In v1, native apps use NIP-46 from the signer in a desktop browser tab (approvals and the trust rule per connection), or Amber and other bunkers.
