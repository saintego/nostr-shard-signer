# nostr-shard-signer

**Sign in with Google, Apple or X for Nostr apps.** Gives any web page a standard NIP-07 `window.nostr` (`getPublicKey`, `signEvent`, `nip04`, `nip44`). New users sign in with an account they already have and get a real Nostr keypair; existing Nostr users sign in with their NIP-07 extension or a NIP-46 bunker. The key is held only in a cross-origin iframe, never in your page.

This package is the loader and TypeScript types for [nostr-bridge.js](https://github.com/saintego/nostr-shard-signer). It doesn't bundle the bridge: `loadNostrBridge()` loads `nostr-bridge.js` from the signer it talks to, so the bridge and the signer always come from the same deployment.

> Alpha software with no security audit; not for high-value keys. Read the [risks](https://docs.shardsigner.com/reference/security.html) first (Web3Auth, `clientId`, data on Evolu's public relay).

```bash
npm install nostr-shard-signer
```

```ts
import { loadNostrBridge } from "nostr-shard-signer";

// Client-side only (it rejects without `window`). Safe to call more than once.
// No config needed: Google/Apple/X through shared sign-in (see Setup).
const NostrBridge = await loadNostrBridge({
  // clientId: "YOUR_WEB3AUTH_CLIENT_ID", // optional: your own Web3Auth project
});

NostrBridge.onAuthChange(({ loggedIn, pubkey }) => {
  // pubkey is hex, or null when logged out
});

// Your own buttons (the floating widget has a Sign in button too):
// NostrBridge.login(); NostrBridge.logout();

// After sign-in, the standard NIP-07 API:
const signed = await window.nostr.signEvent({
  kind: 1, created_at: Math.floor(Date.now() / 1000), tags: [], content: "hi",
});
```

React:

```tsx
useEffect(() => {
  let off = () => {};
  loadNostrBridge().then((bridge) => {
    off = bridge.onAuthChange(setAuth);
  });
  return () => off();
}, []);
```

`loadNostrBridge(config)` takes the same options as `NostrBridge.init(config)`: `clientId`, `nostrOnly`, `globalLogin`, `layout`, `buttonSize`, `mountSelector`, `forceIframe`, `poweredBy`, `locale`, `theme` (`"auto"`, `"light"`, `"dark"`; `NostrBridge.setTheme()` later), `signInUi`, `permissions` (the permission groups the app needs, asked together once), `appSettings` (*More* in the widget, which fires `nostr-bridge:app-settings` on `window`, so your page shows its own settings; `NostrBridge.openPanel()` leads back to the widget), and `bunkerOrigin` for a self-hosted signer. A user who chose their own signer in the widget ("Use my own signer") gets that one instead, without your `clientId`.

## OAuth login on Nostr

The **Sign in** sheet offers Google, Apple and X, through your own Web3Auth `clientId` or, without one, the hosted signer's shared project. Web3Auth checks the login and its MPC network returns the user's key, split into shares so no single party holds it. The key is put back together only in the signer iframe and becomes the user's Nostr keypair. Signing in again with the same account gives the same key; nothing is stored on your server.

- The npub is a normal Nostr identity that works in every client. The widget's profile menu has an **Export key** button, so users can take their nsec to an extension or bunker at any time.
- Keys belong to the Web3Auth project: the same Google account gets a different npub in an app with another `clientId` (shared sign-in is one more project). **Never change the `clientId` of a live app**, add one to an app that used shared sign-in, or remove it, or OAuth users get new, empty identities.
- With shared sign-in, the user can link Google, Apple, Facebook and X to one account in the sign-in window; with your own `clientId` they give different keys.
- With shared sign-in, a user can have several identities on one site and switch between them in the widget; `onAuthChange` reports the new `pubkey`.
- The signer keeps the key away from your page's code, not from the owner of the `clientId`: whoever owns the Web3Auth project decides which sites may use it, so they can run Web3Auth on a page of their own and get the key of any user who signs in there. Users trust an app's owner with the identity they create in that app. With shared sign-in, that owner is whoever runs the hosted signer.

Why use it: onboarding without a browser extension or nsec paste, drop-in NIP-07 (code written for Alby or nos2x works unchanged), extension and bunker users in the same button, the key out of reach of your page's code and XSS, and no backend to run. The [README](https://github.com/saintego/nostr-shard-signer#readme) compares it with other approaches and has a FAQ.

## Types

The package types `NostrBridge` and exports its interfaces (`NostrBridgeConfig`, `NostrBridgeAuthState`, `NostrSignedEvent`, …). It leaves `window.nostr` alone so it coexists with other NIP-07 typings. If nothing else in your project declares `window.nostr`, add at the top of a file:

```ts
/// <reference types="nostr-shard-signer/window" />
```

## Setup

### Shared sign-in: nothing to set up

Call `loadNostrBridge()` without a `clientId`. Users sign in with Google, Apple or X through the hosted signer's own Web3Auth project, or with a NIP-07 browser extension (Alby, nos2x…) or a NIP-46 bunker (Amber, nsecBunker…).

- It works on any site, and a user gets the same npub on every site that uses it.
- It is free while donations cover its Web3Auth bill, and may later be limited per site, become paid, or be turned off. Moving a live app to its own `clientId` then gives its OAuth users new npubs, so if you'll need your own keys or predictable costs, start with your own project (below).
- Whoever runs the hosted signer can obtain shared-mode users' keys. Sites can't: the shared project's allowlist lists only the signer's origin.

For Nostr-only sign-in (no Google/Apple/X), pass `nostrOnly: true`.

> **Upgrading from 0.1.x:** `loadNostrBridge()` without a `clientId` used to mean extension and bunker sign-in only. It now offers Google/Apple/X through shared sign-in too, and the hosted bridge applies that to existing pages by itself. Pass `nostrOnly: true` to keep Nostr-only sign-in. See the [Changelog](https://github.com/saintego/nostr-shard-signer#changelog).

### Your own Web3Auth project (optional, once)

Social login goes through [Web3Auth](https://web3auth.io): the user signs in with Google, Apple or X, and Web3Auth's MPC network gives the signer iframe the user's key, which never leaves that iframe. You use your own Web3Auth project, and declare which sites may use it, so other sites can't use your project (and its quota).

1. **Create a project** in the [Web3Auth dashboard](https://dashboard.web3auth.io) (it now redirects to the MetaMask developer dashboard; free tier; network **Sapphire Mainnet**) and copy its **Client ID**. That is your `clientId`.

2. **Allowlist the origins** under Project Settings → Domains → Allowlist URLs:
   - `https://signer.shardsigner.com`: the hosted signer iframe runs there, and it is what talks to Web3Auth. Without it, sign-in fails with `WEB3AUTH_INIT_FAILED`.
   - Your site's exact origin, e.g. `https://myapp.com` (scheme + host + port, no path). This authorizes your site to use the `clientId`. Without it, the signer refuses with `DOMAIN_NOT_REGISTERED`.
   - For local development, also your dev origin, e.g. `http://localhost:5173`.

3. **Register your origin in the [portal](https://saintego.github.io/nostr-shard-signer/portal/)** (recommended): connect a Nostr key, open **Register clientId**, and enter the `clientId` with your site's origin. This publishes a signed record to a registry on Nostr relays, which the signer checks as well, so sign-in keeps working when Web3Auth's allowlist can't be read. The portal only accepts origins that are already in the allowlist, and refuses localhost and http origins. Add more origins later with **Update Domains**. Without this step sign-in still works, and the console shows a `NOT_IN_REGISTRY` warning.

### When something is wrong

Setup problems are logged in the browser console with an error code and how to fix it. The [error table](https://docs.shardsigner.com/llms-full.txt) (section 5) lists them all.

Full reference: [documentation](https://docs.shardsigner.com) · [llms-full.txt](https://docs.shardsigner.com/llms-full.txt) · [README](https://github.com/saintego/nostr-shard-signer#readme)

## Versioning

0.x: minor versions may contain breaking changes. The hosted `nostr-bridge.js` reports its `NostrBridge.apiVersion`, and the loader warns in the console if it differs from the version these types describe.
