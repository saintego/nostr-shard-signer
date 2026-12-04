---
layout: home
hero:
  name: Shard Signer
  text: Sign in with Google for Nostr apps
  tagline: One script tag. Your users sign in with Google, Apple or X and get a real Nostr key, kept in a signer your page can't read. People who already use Nostr sign in with their extension or bunker.
  actions:
    - theme: brand
      text: Get started
      link: /guide/getting-started.html
    - theme: alt
      text: Try it
      link: https://saintego.github.io/nostr-shard-signer/examples/minimal.html
    - theme: alt
      text: For users
      link: /users/what-is-it.html
    - theme: alt
      text: GitHub
      link: https://github.com/saintego/nostr-shard-signer
features:
  - title: Shared sign-in, no setup
    details: Without a Web3Auth project of your own, users sign in through the signer's shared project and get the same npub on every site that uses it.
  - title: Or your own project
    details: Pass your own Web3Auth clientId for keys of your own project, on your own bill.
  - title: Extensions and bunkers
    details: The same Sign in button offers NIP-07 extensions and NIP-46 bunkers such as Amber. Their keys never touch the signer.
  - title: Plain window.nostr
    details: Your code calls the standard NIP-07 API. Keys stay in the signer's frame, on another origin than your page.
---

```html
<script src="https://signer.shardsigner.com/nostr-bridge.js" data-layout="floating"></script>
```

Or, in a bundled app: `npm install nostr-shard-signer`, then `await loadNostrBridge()` from `"nostr-shard-signer"`.

::: warning Alpha
Shard Signer is alpha software with no security audit: not for high-value keys. Read [the risks](/reference/security.html) first: Web3Auth can recover sign-in keys, the npub depends on the `clientId`, and the account list on Evolu's public relay can be wiped.
:::

Then use `window.nostr` as with any NIP-07 extension. [Getting started](/guide/getting-started.html) has the details and a complete example; [llms.txt](/llms.txt) is the same for AI coding agents.
