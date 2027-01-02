# nostr-shard-signer

**Sign in with Google, Apple or X for Nostr apps.** One `<script>` tag gives your web app a standard NIP-07 `window.nostr`: new users sign in with an account they already have and get a real Nostr keypair, and existing Nostr users sign in with their browser extension or NIP-46 bunker. No extension to install, no nsec to copy and paste. **[Live demo →](https://saintego.github.io/nostr-shard-signer)** · **[Documentation →](https://docs.shardsigner.com)** (also as an [nsite](https://2b70n74ii1k0s96wxeqeihmf4c9wil2oueizx0du0hlfk2vwngshardsigner.nsite.lol/))

<!-- #region alpha -->
> [!WARNING]
> **ALPHA RELEASE — USE AT YOUR OWN RISK**  
> `nostr-shard-signer` is currently in **Alpha** and has **not** undergone a formal security audit.
>
> Because this library manages private key reconstruction in a browser/iframe context, it is vulnerable to frontend supply chain attacks (e.g., if the CDN or iframe host is compromised, keys could be exposed). **Do not use this to secure high-value wallets or significant funds.**
>
> Security reviews, testing, and pull requests are highly encouraged!

**Risks to know before you ship it:**

- **Web3Auth holds the Google/Apple/X sign-in.** Those keys come from Web3Auth's network, and whoever controls the Web3Auth project (`clientId`) can obtain them: with shared sign-in, whoever runs the hosted signer; with your own `clientId`, you. If the project is closed or Web3Auth stops serving it, users can't get their key back through their sign-in; only keys they backed up or moved to another signer keep working.
- **The `clientId` decides the npub.** The same Google account gets a different key under another `clientId`, and shared sign-in is one more project. Never add, change or remove the `clientId` of a live app: its Google/Apple/X users would get new, empty identities.
- **Data on Evolu's relay can be lost.** The signer keeps each account's list (identity names, which site uses which identity, stored and imported identities, links between logins, and for extension and bunker users the approved app data keys) on Evolu's free public relay, which may be wiped (#137, #131). Identities derived from the sign-in come back after a wipe; stored and imported identities survive only in a backup file ("Back up now"). Apps that keep their own data on Evolu's public relay (Evolustr apps) carry the same risk for that data.
- **Extension and bunker users** keep their key in their own signer; for them, only the Evolu list above is at risk.

<!-- #endregion alpha -->

## Login example

```html
<script src="https://signer.shardsigner.com/nostr-bridge.js"></script>
<script type="module">
  // Fires once the state is known (restored session) and on every sign-in / sign-out.
  NostrBridge.onAuthChange(({ loggedIn, pubkey }) => {
    console.log(loggedIn ? "Signed in as " + pubkey : "Signed out");
  });

  // Shows the "Sign in" button; after login, use window.nostr like any NIP-07 extension.
  // Google/Apple/X sign-in goes through the shared sign-in (no setup); pass
  // { clientId } for your own Web3Auth project, or { nostrOnly: true } to turn it off.
  await NostrBridge.init();
</script>
```

That's all a page needs: Google/Apple/X sign-in works through the hosted signer's [shared sign-in](#shared-sign-in-no-clientid), which is free while donations cover it. For keys of your own project, get a Web3Auth `clientId` and register your domain for it, see [Getting Started](#getting-started-2-minutes). A complete page that also publishes a note is in [`examples/minimal.html`](examples/minimal.html).

> **Using an AI coding agent?** Point it at [`llms.txt`](https://saintego.github.io/nostr-shard-signer/llms.txt) (short) or [`llms-full.txt`](https://saintego.github.io/nostr-shard-signer/llms-full.txt) (complete reference). Types: [`nostr-bridge.d.ts`](nostr-bridge.d.ts). Working page: [`examples/minimal.html`](examples/minimal.html).

<!-- #region oauth -->
## OAuth login on Nostr

Nostr has no accounts or passwords: a user *is* a keypair, and every post is signed with the private key (nsec). That is why most Nostr apps start by asking people to install a signer extension or paste an nsec, and why most people leave at that step.

nostr-shard-signer lets them sign in the way they do everywhere else, with Google, Apple or X, and still ends with a normal Nostr key:

1. The user clicks **Sign in** and picks Google, Apple or X in the [Web3Auth](https://web3auth.io) sheet.
2. Web3Auth checks the OAuth login and its MPC network returns the user's secp256k1 private key. The key is split into shares held by independent nodes; no single party, Web3Auth included, holds the whole key.
3. The key is put back together only inside the signer iframe, which runs on a different origin than your app. It becomes the user's Nostr keypair (npub / nsec).
4. Your app talks to it through `window.nostr`, exactly as it would to a browser extension. The page gets the pubkey and signed events, never the nsec.

The next time the user signs in with the same account, they get the same key back. Nothing is stored on your server, and there's no seed phrase to lose.

What users get:

- A standard Nostr identity. Their npub works across Nostr; profiles, follows and notes made in your app show up in every other client.
- A backup prompt. After a few posts, the widget asks them to back up their key: a password-encrypted backup (NIP-49 `ncryptsec`) to copy or download, or the plain nsec. A backup made on one site counts on every site.
- A way out. The widget's profile menu has an **Export key** button that shows their nsec, so they can move it to an extension or bunker and keep using the same identity without your app.
- A profile from day one. If they have no Nostr profile yet, the widget shows the name and picture from their Google, Apple or X account.

Know before you ship:

- **The key belongs to a Web3Auth project:** your own (`clientId`) or the [shared one](#shared-sign-in-no-clientid). Web3Auth gives each project its own keys, so the same Google account gets a different npub in an app with another `clientId`. Never change the `clientId` of a live app, or move it between the shared project and its own: every OAuth user would get a new, empty identity.
- **Each provider is a separate identity.** Signing in with Apple doesn't give the npub the user got with Google.
- **The project owner is trusted with users' keys.** Whoever owns the Web3Auth project (`clientId`) decides which sites may use it, so they can run Web3Auth on a page of their own and get the key of any user who signs in there. The signer keeps the key away from your page's *code*, not from the *owner* of the `clientId`. Users trust an app's owner with the identity they create in that app, as with any Web3Auth embedded wallet. With shared sign-in, that owner is whoever runs the hosted signer.
- Users who already have a Nostr key shouldn't use OAuth. They sign in with their extension or bunker from the same **Sign in** sheet and keep their identity.

<!-- #endregion oauth -->
## Shared sign-in (no `clientId`)
<!-- #region shared -->

A page that passes no `clientId` gets Google/Apple/X sign-in through the hosted signer's own Web3Auth project. No Web3Auth account, no allowlist and no registration in the portal: it works on any site.

- **Sign-in happens in the widget; account choices in a small window on the signer's own address.** The widget's Sign in opens Web3Auth's panel in the widget, with the page's extension or bunker offered under it. A new account and a site the account already uses finish there. Anything that shows the account (choosing an identity on a site it isn't used on yet, linking another sign-in, Manage, backup) continues in a window on the signer's own address, which no page can cover, from a click in the widget and without signing in again. With `signInUi: "buttons"` the whole sign-in runs in that window, with the signer's own buttons. The Web3Auth session ends as soon as the user's key is ready; the widget keeps this site's identity on the device, sealed with a key the browser won't hand out, until the user signs out here or 30 days pass. Signing out on one site leaves the others signed in. `NostrBridge.login()` opens the same panel; the user then continues there.
- **Several identities per site.** On a site the user already uses, the window shows "Welcome back": their identities, where each was created and which sites use it. They pick one for this site, pair another, create a new one (with their Google name and picture only if they tick it), or unpair one. An identity's **Sites** list removes one site from it (a preview that's gone, a site they left), after a confirmation: the site can no longer sign as it, and what it was allowed, its records and its Activity are deleted, so it starts like a new site if used again ([#303](https://github.com/saintego/nostr-shard-signer/issues/303)). A new account's first identity starts with the name and picture of the account they signed in with, unless they untick it. In the widget's profile panel they switch between the identities paired with this site; the page sees each switch through `onAuthChange` with the new `pubkey`. A request is signed by the identity that was active when it arrived, and `signEvent` with another identity's `pubkey` is refused. The site can tell that identities used on it belong to the same person, and the widget says so.
- **Several accounts on one site** ([#307](https://github.com/saintego/nostr-shard-signer/issues/307)). In the widget's profile panel, "Add another account" signs in with another Google, Apple or X login, or connects the page's extension or bunker; the user switches between them there, and the page sees each switch through `onAuthChange`. The page can't choose the extension or bunker account: the signer switches to one only when the user added or picked it in the widget, and after a reload only to the one that was in use. "Log out of this account" moves to the next account; "Log out of all accounts" signs every one out on this site, like `NostrBridge.logout()`, for example before someone else uses the browser. The accounts inside an extension or bunker are managed there, so the panel has no "Add or manage identities" while one is in use and says so ([#169](https://github.com/saintego/nostr-shard-signer/issues/169)). As with identities, the site can tell that these accounts belong to the same person.
- **Backup and restore.** "Back up now" in the widget (after some use) opens the sign-in window at Backup: the account's master key (with a password, NIP-49, or plain) and an encrypted backup file with the identities' names and sites. Restoring happens only at `https://signer.shardsigner.com/restore/`, typed in or bookmarked by the user (it refuses to run in a frame; it also refuses windows another page opened when the browser shows it, which it doesn't for links opened with `noopener`, the default for `target="_blank"`): with the master key, or the backup file opened by the master key, a NIP-07 extension or a bunker (Amber) holding it. It lists the identities and exports their keys into another signer. With a backup file, it also offers to put back into the account what the account's list lacks, for instance after the sync service that keeps the list was reset: identities (brought-over and imported ones with their keys) and the sites they were paired with (#137). Nothing in the list is removed or renamed. The backup file also keeps signed copies of the account's Nostr events (Evolustr app-key vaults, the signer's counter and links, each identity's profile, follows and relay list); `/restore`'s **Publish again** sends them back unchanged, after reading every relay (the signer's and each identity's own write relays): anything with a newer version anywhere is skipped, and each event goes to the relays it belongs on. Profiles, follow lists and relay lists are sent only when ticked, since a relay without the newer one would take the old copy; so are links from a backup older than 30 days, since an old one could bring back a link removed later. No page can start an export or a restore.
- **One account, several sign-ins.** The account's identities are derived from the first sign-in (Google, Apple, Facebook or X). In the sign-in window's Manage, the user can link another one: it then opens the same identities, or only the ones the user chooses. Each linked sign-in is another way in, for good (unlinking isn't a revocation); the window says so before linking and shows which account is being linked. Signing in with a provider that opens nothing asks whether the user made an account with another one, instead of quietly creating a second account. With shared sign-in, accounts are tied to the provider's user ID: if the first sign-in's account is lost, linked sign-ins keep working only while their links can be found online, so the backup matters.

- **One identity across sites.** A user gets the same npub on every site that uses shared sign-in. Sites with their own `clientId` give them other npubs.
- **Free while donations cover it.** Web3Auth bills the shared project for every monthly active user, on every site. Donations pay for it: support it on Geyser <!-- TODO: Geyser project link -->. If they stop covering the bill, shared sign-in may get a free allowance per site with payment above it ([#32](https://github.com/saintego/nostr-shard-signer/issues/32)–[#35](https://github.com/saintego/nostr-shard-signer/issues/35)), or be turned off. Plan for that.
- **Switching later costs your users their npub.** A site that later moves to its own `clientId` (to avoid paying, for example) gives its OAuth users new, empty npubs there. Users who backed up their key keep their identity and can sign in with it through an extension or bunker. If you expect to need your own project, start with it.
- **Safari and iPhone: signed out when the browser quits.** Safari, and every browser on iPhone and iPad, keeps the widget's stored data (in the site's page) only until the browser quits (#75). Users then sign in to that site again and get the same identities: keys come from the sign-in, not from the browser. The account's list (identity names, which sites each is used on) also has an encrypted copy on the relays, without any key, so it comes back even when Evolu's relay was reset. The widget tells them once (#75). What only the widget kept (the trust rule's "this site wrote last" records, Sign-in answers) is asked again.
- **Who can obtain the keys.** Whoever runs the hosted signer owns the shared project and can obtain shared-mode users' keys, as an app owner can with its own `clientId`. In practice that's everyone who can change the code served on the signer's origin: write access to this repository, its CI workflows and their secrets, the hosting provider, and the build's dependencies. The signer's origin is shared with the portal and examples until it moves to its own domain ([#60](https://github.com/saintego/nostr-shard-signer/issues/60)). The project's Web3Auth allowlist lists only the signer's origin, never a site's, so no site can obtain other sites' users' keys.
- **Sensitive requests open a small window.** Any site may embed the signer here and the identity is the same on every site, so decrypts, replacing the profile, follows or relays, deletions, Evolustr app keys and key export are confirmed in a popup on the signer's own origin, which no page can cover or restyle. The user clicks "Review this request" in the widget, then approves in the popup (it opens from that click, so popup blockers don't interfere).
- **The operator can block a single site** (abuse, phishing, or more users than donations cover) without turning shared sign-in off for everyone. A blocked site's users keep extension and bunker sign-in; the console shows `SHARED_BLOCKED`. See [Blocking a site from shared sign-in](#blocking-a-site-from-shared-sign-in).
- **If it is turned off**, shared-mode users can't sign in with Google/Apple/X until it is back, with the same keys. Their key backup still works. The widget asks every OAuth user to back up their key.

To opt out, pass your own `clientId` (keys of your project, your Web3Auth bill), or `nostrOnly: true` (extension and bunker sign-in only). The console says which sign-in the page got.

> **Existing pages without a `clientId`: this changes what they offer.** Before shared sign-in, `NostrBridge.init()` without a `clientId` meant extension and bunker sign-in only. Pages that load the hosted `nostr-bridge.js` get the new behaviour without a release on their side: once shared sign-in is live they offer Google/Apple/X too, with keys the signer's operator can obtain, one npub shared with every other shared-mode site, and users counted on the shared project's bill. To keep Nostr-only sign-in, add `nostrOnly: true` (or `data-nostr-only="true"` on the script tag). See the [Changelog](#changelog).

<!-- #endregion shared -->
<!-- #region why -->
## Why nostr-shard-signer

- **Onboarding without Nostr knowledge.** New users start with a Google, Apple or X login, not a key-management lesson.
- **Drop-in NIP-07.** Code written for Alby or nos2x works unchanged; there is no new signing API to learn.
- **Every user in one button.** OAuth for newcomers, NIP-07 extensions and NIP-46 bunkers for existing users, all behind the same `window.nostr`.
- **The key stays out of your page's code.** It lives only in a cross-origin iframe, so your app's code, its dependencies and an XSS bug can't read it. (The owner of the Web3Auth project still can obtain it; see [Security Model](#security-model).)
- **No backend to run, no account to create.** Use the hosted signer; Google/Apple/X sign-in works out of the box through [shared sign-in](#shared-sign-in-no-clientid). A free Web3Auth `clientId` of your own is optional.
- **Your quota stays yours.** A domain may only use your own `clientId` once it is in your Web3Auth allowlist or registered by you on Nostr.
- **Sessions survive reloads**, and confirmations for sensitive actions (profile changes, DMs, zaps) are built in.
- **Open source** (MIT) and self-hostable.

## Compared with other approaches

|                                             | nostr-shard-signer             | [nostr-login](https://github.com/nostrband/nostr-login) | [nsec.app](https://nsec.app) ([Noauth](https://github.com/nostrband/noauth)) | [window.nostr.js](https://github.com/fiatjaf/window.nostr.js) | [Pomegranate](https://pkg.go.dev/fiatjaf.com/pomegranate) | OAuth bunker (key on a server) | Web3Auth SDK in your app | Key generated in the page |
| ------------------------------------------- | :----------------------------: | :-----------------------------: | :-------------------------: | :-------------------: | :-----------------------------: | :-------------------------: | :----------------------: | :-----------------------: |
| What it is                                  | `window.nostr` provider        | `window.nostr` provider         | Web-based NIP-46 bunker     | `window.nostr` provider | Sharded NIP-46 bunker         | Server-side NIP-46 bunker   | Wallet SDK               | DIY                       |
| Sign in with Google / Apple / X             | ✅                             | ❌                              | ❌                          | ❌                    | ✅ Google                       | ✅                          | ✅                       | ❌                        |
| New users without a Nostr key               | ✅ OAuth                       | ✅ sign-up at a bunker, or a local key | ✅ create a key there | ✅ sign-up at a bunker | ✅                             | ✅                          | ✅                       | ✅                        |
| Existing users: extension or bunker         | ✅ same button                 | ✅ (+ read-only)                | ✅ import key               | ✅                    | ✅ import key                   | usually ❌                  | ❌ you build it          | ❌ nsec paste             |
| Where the key is while in use               | signer iframe, user's browser  | extension, bunker, or the page (local keys) | nsec.app, user's browser | the user's bunker | never whole: shards on operators | the bunker server         | your page                | your page                 |
| Your page's JS (and XSS) can't read the key | ✅                             | ✅ (❌ with local keys)         | ✅                          | ✅                    | ✅                              | ✅ (the server can)         | ❌                       | ❌                        |
| The app's owner can't obtain the key        | ❌ with OAuth (✅ extension / bunker) | ✅ (❌ with local keys)   | ✅                          | ✅                    | ✅                              | ✅ (the bunker operator can) | ❌                      | ❌                        |
| No server ever holds the whole key          | ✅                             | ✅ (depends on the bunker)      | ✅                          | ✅ (depends on the bunker) | ✅                         | ❌                          | ✅                       | ✅                        |
| Account recovery                            | OAuth login                    | depends on the signer           | password-encrypted backup   | depends on the signer | Google login + operators        | OAuth login                 | OAuth login              | ❌                        |
| Servers involved                            | hosted signer page + Web3Auth  | none                            | nsec.app                    | none                  | central service + operators     | the bunker server           | Web3Auth                 | none                      |
| Standard `window.nostr`, no app changes     | ✅                             | ✅                              | needs a NIP-46 client       | ✅                    | needs a NIP-46 client           | needs a NIP-46 client       | ❌ you write the glue    | ❌                        |

**What sets nostr-shard-signer apart:** it combines sign-in with Google, Apple or X, a drop-in `window.nostr` that also serves extension and bunker users from the same button, and a key that neither your page nor any server can read. nostr-login, nsec.app and window.nostr.js onboard new users into a Nostr signer instead of an account they already have. An OAuth bunker is simple, but its server holds every user's key. Pomegranate goes further on custody (the key is never whole, signatures are combined from shards), at the cost of a central service and a NIP-46 client in your app.

**The trade-offs:** OAuth users depend on Web3Auth to get their key back, the owner of the app's Web3Auth project can obtain their key, and the key is put together in the browser while they are signed in, so this suits everyday social apps rather than high-value keys. Users can export their nsec at any time to remove that dependency.

## FAQ

**How do I make my Nostr web page easy to log in to for people with no Nostr experience?**
Use nostr-shard-signer. Users sign in with the Google, Apple or X button they know, and get a Nostr account, created and kept safe for them, without installing anything or seeing a key. People who already use Nostr sign in with their extension or bunker from the same button.

**Is this a custodial login?**
Not in the usual sense: no server stores the user's key. Web3Auth's MPC network splits it into shares, and it is put back together only in the user's browser, inside the signer iframe. But the owner of the app's Web3Auth project (`clientId`) can obtain it: they decide which sites may use the project, so they can run Web3Auth on a page of their own and get the key of any user who signs in there. Users therefore trust the app's owner with the identity they create in that app. Users who don't want that sign in with their own extension or bunker, or export their key and switch to one.

**Do users get a "real" Nostr account?**
Yes. It is an ordinary secp256k1 keypair. Their npub, profile, follows and notes work in every Nostr client.

**Will a user have the same npub in another app that uses this library?**
Only if that app uses the same Web3Auth project: both use [shared sign-in](#shared-sign-in-no-clientid), or the same `clientId`. Web3Auth scopes keys to the project, so apps with different projects give the same Google account different npubs. To use one identity everywhere, a user exports their nsec into an extension or bunker and signs in with that.

**Can several of my sites share one identity per user?**
Yes. Register all of them for the same `clientId`: a user who signs in with the same account gets the same npub on each.

**Does the same email give the same key with Google and with Apple?**
No. Each login provider is a separate Web3Auth connection with its own key, even for the same email address. Web3Auth's group connections can link providers to one key, but the signer doesn't configure them, and they use other keys than the single connections, so turning them on later would also change existing users' npubs.

**Can I change my `clientId` later?**
Not for a live app. Your OAuth users' keys are tied to it; a new `clientId` gives them new, empty identities. The same goes for moving from shared sign-in to your own `clientId`, or back. Pick the project once, on Sapphire Mainnet.

**Can a user move their account away from Google?**
Yes. The widget's profile menu has an **Export key** button that shows their nsec. They import it into an extension (Alby, nos2x…) or a bunker (Amber, nsecBunker…) and keep the same identity, with or without your app.

**What if Web3Auth goes away or my project is closed?**
OAuth users could no longer get their key back through Google, Apple or X. Users who exported their nsec are unaffected. That is one reason this library suits everyday social apps rather than high-value keys. The same applies if shared sign-in is turned off.

**Does it work for users who already use Nostr?**
Yes. The same **Sign in** sheet offers their NIP-07 extension or a NIP-46 bunker, and their existing identity is used. For a page that offers only that, call `NostrBridge.init({ nostrOnly: true })`.

**Do I have to change my Nostr code?**
No. Anything written against `window.nostr` (`getPublicKey`, `signEvent`, `nip04`, `nip44`) keeps working. The bridge signs and encrypts; publishing to relays stays your app's job.

**Does it need a backend or cost anything?**
The hosted signer and registrar are free to use, and there is no server of your own to run. [Shared sign-in](#shared-sign-in-no-clientid) is free while donations cover its Web3Auth bill, and may later be limited per site or become paid. With your own `clientId`, you pay Web3Auth for your users; check Web3Auth's pricing for its free-tier limits. You can also self-host everything (see [Deployment](#deployment)).

**Can my page or an XSS bug read the user's key?**
No. The key only exists in the signer iframe on another origin, which the browser keeps apart from your page. Your page only receives the pubkey and signed events. The risks are the signer host itself (see the warning at the top) and the owner of the Web3Auth project, who can obtain users' keys (see "Is this a custodial login?").

**Which signing requests need confirmation?**
With OAuth login, the signer sorts requests by what they're for (posting, lists and app data, private chats, encrypted group chats, sync, profile and contacts, uploads, logins) and asks once per group and site: Allow, Ask each time or Deny ([Permission groups](#permission-groups)). On the site where the account was made, it asks nothing for what that site does itself. Posting is allowed on every site by default. Whatever the settings, it asks when a site would replace or delete what another app wrote, change where posts or private messages go, or read data the user encrypted for another app. Extensions and bunkers apply their own rules.

**Does it work with React, Vue, Svelte or Next.js?**
Yes. Use the [`nostr-shard-signer`](https://www.npmjs.com/package/nostr-shard-signer) npm package's `loadNostrBridge()` client-side, or the script tag in your HTML shell. [`llms-full.txt`](llms-full.txt) has framework notes.

<!-- #endregion why -->
## How it works
<!-- #region how-it-works -->

**Two login paths, one API:**

| Mode                                      | Who it's for                                  | How it works                                                                                                                                                                                                                |
| ----------------------------------------- | --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Web3Auth OAuth**                        | Users new to Nostr or who prefer social login | Google, Apple, or X → MPC key is derived and held inside a sandboxed cross-origin iframe. The nsec never leaves that context.                                                                                               |
| **NIP-07 extension or NIP-46 bunker**     | Users who already hold their own Nostr key    | An installed extension (Alby, nos2x…) is used directly. Without one, [`window.nostr.js`](https://github.com/fiatjaf/window.nostr.js/) connects to a NIP-46 bunker (Amber, nsecBunker…) over an encrypted relay channel. The parent app sees only signed events — never the key. |

The bridge detects a stored session on load and switches modes transparently. Both expose an identical `window.nostr` API, so client code is the same regardless of which path the user chose.

> **Need zero client-side key reconstruction?** Users can keep their key in a NIP-46 bunker they control, such as Amber on their phone or a self-hosted [nsecBunker](https://nsecbunker.com); nostr-shard-signer then just passes calls through.

<!-- #endregion how-it-works -->
## Security Model
<!-- #region security -->

| Threat                                  | Mitigation                                                                                                        |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Parent page JS reading your nsec        | Key lives only in a cross-origin iframe; Same-Origin Policy makes it unreachable                                  |
| Owner of the clientId obtaining users' keys | **Not prevented.** The owner controls the Web3Auth project's allowlist, so they can run Web3Auth on a page of their own and get the key of any user who signs in there (true of every Web3Auth embedded wallet). Users trust the app owner with the identity they create in that app; users who don't sign in with their own extension or bunker |
| Browser extension / XSS on parent page  | Same isolation — the iframe context is physically separate                                                        |
| Domain spoofing to steal Web3Auth quota | The page origin must be in the NIP-33 registry on Nostr or in the clientId's Web3Auth allowlist (only its owner can edit it); the registrar only registers allowlisted origins. The registry's root key is built into the signer, so a page can't point the signer at a registry it signed itself. Shared sign-in is open to every site by design |
| A site obtaining shared-mode users' keys | The shared project's Web3Auth allowlist lists only the signer's origin, so no site can run Web3Auth with its `clientId`. If someone adds a site there, the signer pauses new shared sign-ins and a check every 6 hours alerts the operator ([Watching the shared project](#watching-the-shared-project)) |
| Rogue iframe injected by attacker       | `event.source === window.parent` check + `_parentOrigin` derived from `document.ancestorOrigins` (not URL params) |
| Host page hiding or covering a prompt (clickjacking) | Approve, Allow, Unlock and reveal-key buttons react only 0.7 s after they appear, after the iframe is resized, or after the tab becomes visible again; in Chromium, also only while the browser vouches that nothing covers or hides them. In shared sign-in, where any site may embed the signer, decrypts, profile, follow-list and relay-list replacements, deletions, Evolustr app keys and key export are shown in a popup on the signer's own origin, which no page can frame or style (two clicks). Moving the iframe under the cursor without resizing it isn't detected in the iframe itself |
| Host page opening the profile panel under the user's click (`NostrBridge.openPanel()`), or hiding the panel the user opened | The page can't pick a tab or text, and it never opens over a question or next to an open signer window. A panel the page opened ignores every click for 0.7 s after it appears or changes size. In every panel, also one the user opened with a click on the avatar, Log out, switching identity, Allow / Ask / Deny and showing or copying the secret key are guarded like the prompts above (in Chromium, only while nothing covers or hides them): the page owns the frame, so it can make it transparent over its own bait ([#323](https://github.com/saintego/nostr-shard-signer/issues/323)) |
| A third site framing the app            | The signer refuses to run when the page that embeds it is itself inside a frame (`NESTED_FRAME`): only the direct parent's origin is known |
| null-origin postMessage attacks         | All `window.addEventListener("message")` handlers reject `event.origin === "null"` unconditionally                |

---

<!-- #endregion security -->
## Getting Started (2 minutes)

### 1. Use your own Web3Auth project (one-time, optional)

Skip this step to use [shared sign-in](#shared-sign-in-no-clientid) (call `NostrBridge.init()` without a `clientId`), or for Nostr-only sign-in (`NostrBridge.init({ nostrOnly: true })`).

1. Get a Web3Auth `clientId` (free, Sapphire Mainnet) from [Web3Auth](https://web3auth.io)
2. In its dashboard, under Project Settings → Domains → Allowlist URLs, add `https://signer.shardsigner.com` and your app's origin (e.g. `https://myapp.com`).
3. In the [Developer Portal](https://saintego.github.io/nostr-shard-signer/portal/), connect your Nostr key, open the **Register clientId** tab, and register the `clientId` with your app's origin. The registrar only accepts origins that are in the Web3Auth allowlist.

The signer accepts an origin found in either the registry or the Web3Auth allowlist, and warns in the console when one of them is missing it.

**Sign up and Sign in on your site.** With your own `clientId` the widget shows two buttons. After the user signs in with your Google/Apple/X project, they choose **an account only for your site** (its key comes from your project, so you can obtain it) or **their global account** (the same identities on every site that uses this signer; the signer's operator can open it, you can't). Sign in never creates an account. The global account is a second step in a small window on the signer's address ("Continue with your global account"). On a returning device a global account opens for 7 days after the last sign-in with your project, then the widget asks for that sign-in again (one click); an account only for your site lasts as long as your project's Web3Auth session. A user with an account only for your site can later add it to their global account ("Use this account on other sites" in the profile panel): it then works on other sites too, and you keep the access you had. `globalLogin: "off"` offers only accounts for your site, `globalLogin: "require"` only the global account (`data-global-login` on the script tag).

Keep key export on in the project's settings: without it Web3Auth can't give users their Nostr key, and the widget says "This site's sign-in setup doesn't allow Nostr keys" (`KEY_EXPORT_OFF` in the console).

### 2. Add the bridge to your app

<!-- #region install -->
**Try it first**, no setup: the [minimal example](https://saintego.github.io/nostr-shard-signer/examples/minimal.html) (sign in, then sign and publish a note), the [Evolustr example](https://saintego.github.io/nostr-shard-signer/examples/evolustr.html) (a local-first app on the same sign-in), or the [Developer Portal](https://saintego.github.io/nostr-shard-signer/portal/).

One `<script>` tag:

```html
<script src="https://signer.shardsigner.com/nostr-bridge.js"></script>
```

Or, in an app built with a bundler (React, Vue, Svelte…), the npm package, which also ships the TypeScript types:

```bash
npm install nostr-shard-signer
```

```ts
import { loadNostrBridge } from "nostr-shard-signer";

// Client-side only: loads the bridge from the signer, then works like NostrBridge.init().
const NostrBridge = await loadNostrBridge({ clientId: "YOUR_WEB3AUTH_CLIENT_ID" });
```

Either way you get `NostrBridge` and a standard `window.nostr`. The npm section further down has the details.

#### Pin a version of the bridge

The address above always serves the newest bridge. To choose yourself when it changes, load a released version with its hash; the browser then refuses any other content:

```html
<script src="https://signer.shardsigner.com/v/0.2.0/nostr-bridge.js"
        integrity="sha384-unxlcLAEILwu6l/T43WCJNC1oC2Jxe9gUN/nqjahTgnTPBsfL5xTgAPMlPRg43jr"
        crossorigin="anonymous"></script>
```

- A released version never changes. All versions and their hashes: [`bridgeVersions/versions.json`](https://github.com/saintego/nostr-shard-signer/blob/main/bridgeVersions/versions.json).
- **You then get no fixes to the bridge until you change the version**, security fixes included, so watch the [releases](https://github.com/saintego/nostr-shard-signer/releases).
- It pins only the script in your page. The signer in the iframe, which holds the key, is always the newest. Its tests run every released bridge, but how long old ones stay supported isn't decided yet ([#19](https://github.com/saintego/nostr-shard-signer/issues/19)).
- The npm package's `loadNostrBridge()` loads the newest bridge.
<!-- #endregion install -->

### 3. Call standard `window.nostr` — just like any NIP-07 extension

```js
// Initialize the bridge (required once). clientId is optional (without it,
// shared sign-in); bunkerOrigin defaults to the hosted signer; set it only
// when self-hosting.
await NostrBridge.init({ clientId: "YOUR_WEB3AUTH_CLIENT_ID" });

// After the user signs in via the widget, use the standard NIP-07 API
const pubkey = await window.nostr.getPublicKey();
console.log("User pubkey:", pubkey);

// Sign an event
const event = {
  kind: 1,
  created_at: Math.floor(Date.now() / 1000),
  tags: [],
  content: "Hello Nostr!",
};
const signed = await window.nostr.signEvent(event);

// Encrypt/decrypt (if needed)
const encrypted = await window.nostr.nip04?.encrypt("target-pubkey", "secret");
const decrypted = await window.nostr.nip04?.decrypt("sender-pubkey", encrypted);
```

**That's it.** Your app now has:

- ✅ Web3Auth OAuth for new users (Google, Apple, X)
- ✅ NIP-07 extensions (Alby, nos2x…) and NIP-46 bunkers (Amber, nsecBunker…) for existing Nostr users
- ✅ Automatic session persistence across page reloads
- ✅ Zero friction — users pick their preferred login path

### Why no big rewrite is needed

The bridge **only** uses the standard NIP-07 API:

- `window.nostr.getPublicKey()`
- `window.nostr.signEvent(event)`
- `window.nostr.nip04.encrypt/decrypt()`
- `window.nostr.nip44.encrypt/decrypt()`

If your app already uses any Nostr extension (Alby, nos2x, etc.), replacing it with this bridge is a **drop-in substitute** — your code stays the same.

### Optional: React to login/logout, use your own buttons

```js
// Called with the current state once known, then on every change. Returns unsubscribe.
const unsubscribe = NostrBridge.onAuthChange(({ loggedIn, pubkey }) => {
  if (loggedIn) console.log("User logged in:", pubkey);
  else console.log("User logged out");
});

// Plain-HTML alternative: the same data as a window event.
window.addEventListener("nostr-bridge:auth", (e) => console.log(e.detail.loggedIn));

// Your own buttons (the floating widget keeps working alongside them).
loginButton.onclick = () => NostrBridge.login(); // opens the sign-in modal
logoutButton.onclick = () => NostrBridge.logout();
```

`NostrBridge.init()` is idempotent (a second call returns the first call's promise, so React StrictMode needs no guard), and `NostrBridge.ready` resolves once it has completed. The older `message` event with `e.data.type === "AUTH_STATE"` and `e.origin === ""` is still dispatched.

The script tag can also carry the config, so no init call is needed:

```html
<script src="https://signer.shardsigner.com/nostr-bridge.js"
        data-client-id="YOUR_WEB3AUTH_CLIENT_ID" data-layout="floating"></script>
```

#### npm (bundled apps)

The [`nostr-shard-signer`](https://www.npmjs.com/package/nostr-shard-signer) package replaces the script tag in apps built with a bundler, and ships the TypeScript types:

```bash
npm install nostr-shard-signer
```

```ts
import { loadNostrBridge } from "nostr-shard-signer";

// Client-side only. Instead of NostrBridge.init(config); also idempotent.
const NostrBridge = await loadNostrBridge({ clientId: "YOUR_WEB3AUTH_CLIENT_ID" });
NostrBridge.onAuthChange(({ loggedIn, pubkey }) => { /* ... */ });
```

The package doesn't bundle the bridge: `loadNostrBridge()` loads `nostr-bridge.js` from the signer it talks to (`<bunkerOrigin>/nostr-bridge.js`), so the bridge and `signer.html` always come from the same deployment. To type `window.nostr` as well, add `/// <reference types="nostr-shard-signer/window" />`.

Without npm, [`nostr-bridge.d.ts`](nostr-bridge.d.ts) types `NostrBridge` and exports its interfaces (`import type { NostrBridgeConfig, NostrBridgeAuthState } from "./nostr-bridge"`). It leaves `window.nostr` alone so it coexists with other NIP-07 typings; include [`nostr-bridge-window.d.ts`](nostr-bridge-window.d.ts) as well if nothing else declares `window.nostr`.

> **Most apps don't need this.** If `window.nostr.getPublicKey()` succeeds, the user is logged in. If it throws, they're not — simple as that.

### Setup errors

If the signer can't start (domain not registered for the clientId, Web3Auth allowlist missing, …) the bridge logs `nostr-bridge: signer error CODE: …` with a fix hint in the page console, and dispatches `{ type: "SIGNER_ERROR", code, message, hint }` as a `message` event with `e.origin === ""`. If the page has an extension or window.nostr.js, the widget's Sign in button still works through it. The codes are listed in [`llms-full.txt`](llms-full.txt).

---

<!-- #region architecture -->
## Architecture

```
┌─────────────────────────────────────────────┐
│  Parent App  (app.example.com)              │
│                                             │
│  <script src="nostr-bridge.js">             │
│  window.nostr  ← Proxy object               │
│                                             │
│  ┌───────────────────────────────────────┐  │
│  │ <iframe src="<pages>/signer.html">    │  │
│  │                                       │  │
│  │  signer.html                          │  │
│  │  ├─ Web3Auth MPC login UI             │  │
│  │  ├─ nsec held in isolated JS context  │  │
│  │  └─ Signs/encrypts via nostr-tools    │  │
│  └───────────────────────────────────────┘  │
│          ↑↓  postMessage (NIP-46 RPC)       │
└─────────────────────────────────────────────┘
                        ↑
             NIP-33 registry check
                        ↑
┌─────────────────────────────────────────────┐
│  registrar-worker.js  (Cloudflare Worker)   │
│  POST /register  POST /update (two-phase)   │
│  REGISTRY_KV: short-lived mutex (60s TTL)   │
│  CHALLENGES_KV: nonces (TTL 5m)             │
│  Source of truth: NIP-33 events on relays   │
└─────────────────────────────────────────────┘
                        ↑
         register/update via UI or curl
                        ↑
┌─────────────────────────────────────────────┐
│  portal/index.html  (GitHub Pages)          │
│  ├─ nostr-bridge.js → window.nostr          │
│  ├─ Connect Nostr key (Alby / NIP-07)       │
│  ├─ Register tab: clientId + domain         │
│  └─ Update tab: sign nonce (kind 27235)     │
└─────────────────────────────────────────────┘
```

### Three-state iframe UI

```
[Login Button] ──login──► [Floating Avatar] ──click──► [Profile Modal]
                                 ▲                            │
                                 └──────────── close ─────────┘
```

The iframe resizes its container by sending `{ type: "RESIZE", state: "button" | "avatar" | "modal" }` messages to the parent.

---

## Login Modes

### Mode 1 — Web3Auth OAuth (default)

With the page's own `clientId`, or the hosted signer's [shared project](#shared-sign-in-no-clientid) without one.

Users click the login button inside the iframe, pick a social provider (Google, Apple, X), and Web3Auth derives a Nostr keypair via MPC. The nsec is reconstructed only inside the cross-origin iframe context and is never serialised to `localStorage` or sent over the wire.

Unlike storing an nsec on a server, MPC splits the key into threshold shares distributed across independent nodes — no single party, including Web3Auth itself, ever holds the complete key, so a server breach yields only an unusable fragment. The key is still put back together for whoever runs Web3Auth with the project's `clientId` on an allowlisted page, which the project owner controls (see [Security Model](#security-model)).

This is the recommended mode for apps whose users may not have a Nostr identity yet.

### Mode 2 — NIP-46 Bunker via `window.nostr.js`

For users who already control their Nostr key, the bridge optionally loads [`window.nostr.js`](https://github.com/fiatjaf/window.nostr.js) (WNJ) — a lightweight NIP-46 client that connects to any remote bunker over Nostr relays.

**How the handoff works:**

1. `NostrBridge.init()` loads the WNJ CDN bundle (if `forceIframe: false`).
2. Clicking **Sign in** opens the Web3Auth login with a *Nostr signer or bunker* option right above it. Picking that opens WNJ's connect UI (bunker URL entry or QR scan for Amber).
3. Once the user connects, WNJ stores the bunker session in `localStorage` and exposes `window.nostr`.
4. The bridge detects WNJ's session and switches to `MODE_WNJ`: all `window.nostr` calls are routed to WNJ. The bridge's widget shows the connected profile; WNJ's own floating pill is hidden so only one widget appears, and **Disconnect** in the profile also forgets the WNJ bunker.
5. On subsequent page loads the session is restored silently — no UI shown, no modal opened.

`window.nostr.js` doesn't run next to a browser extension, so extension users are offered the extension. If the extension stops answering, the widget says so after 15 seconds; **Sign in another way** reloads the page without the extension, and a bunker can be connected.

**Compatible remote signers:**

| Signer                                        | Platform    | Notes                              |
| --------------------------------------------- | ----------- | ---------------------------------- |
| [Amber](https://github.com/greenart7c3/Amber) | Android     | Phone acts as bunker via NIP-46    |
| [nsecBunker](https://nsecbunker.com)          | Self-hosted | Full custody, relay of your choice |

Any other NIP-46 remote signer works too: paste its `bunker://` URL, or scan the `nostrconnect://` QR code with the signer app.

**`NostrBridge.init()` option:**

```js
NostrBridge.init({
  clientId: "YOUR_WEB3AUTH_CLIENT_ID",
  forceIframe: false, // default — loads WNJ; set true to skip WNJ entirely
});
```

Setting `forceIframe: true` disables WNJ loading and always uses the Web3Auth iframe, regardless of any stored bunker session.

---

---

<!-- #endregion architecture -->
## File Structure

```
nostr-shard-signer/
├── nostr-bridge.js          # Parent wrapper — injects iframe, proxies window.nostr
├── site-config.js           # Portal client ID, signer origin and registrar URL for the hosted portal and examples
├── nostr-bridge.d.ts        # TypeScript declarations for NostrBridge
├── nostr-bridge-window.d.ts # Opt-in: types window.nostr as the bridge's signer
├── llms.txt, llms-full.txt  # Docs for AI coding agents (published to GitHub Pages)
├── bridgeVersions/          # Released copies of nostr-bridge.js, never changed; apps can pin them (#18)
├── npm/                     # npm package "nostr-shard-signer": loadNostrBridge() + types
├── tests/                   # Playwright smoke tests (bridge + signer + loader), type tests
├── examples/minimal.html    # Minimal integration example
├── bunker/                  # Vite + React + TypeScript bunker app
│   ├── src/                 # App source (compiles → signer.html on the signer's origin)
│   │   ├── lib/shared.ts    # Shared sign-in: the signer's own Web3Auth clientId and off switch
│   │   └── vendor/stufftr-ui/  # @stufftr/ui 0.2.0, pinned and checked (scripts/vendor-stufftr-ui.sh)
│   └── vite.config.ts
├── docs/                    # The documentation site (VitePress, #133): https://docs.shardsigner.com and an nsite; pages include regions of this README and llms-full.txt
├── portal/
│   ├── index.html           # Developer portal — register/update clientIds via UI
│   └── portal.js, portal.css, …  # Its modules and styles, loaded as they are (no build)
├── vercel.json              # Self-hosting on Vercel: the signer only (scripts/assemble-signer.sh)
├── registrar/
│   ├── registrar-worker.js  # Cloudflare Worker — NIP-33 registry API
│   ├── *.js                 # Its modules: registration, sync, relays, Web3Auth allowlist, …
│   ├── wrangler.toml        # Worker configuration
│   └── package.json
└── .github/
    └── workflows/
        └── deploy.yml       # CI/CD — the signer, the site and the Worker on push to main
```

On every push to `main`, GitHub Actions deploys the signer to its own origin, the portal and docs to GitHub Pages, and the Cloudflare Worker. The signer's origin serves nothing else (#60): every script there could read its storage.

| URL                                                       | Asset                                          |
| --------------------------------------------------------- | ---------------------------------------------- |
| `https://signer.shardsigner.com/signer.html`              | the signer (Cloudflare Pages project `shardsigner`) |
| `https://signer.shardsigner.com/nostr-bridge.js`          | the bridge, next to its signer                 |
| `https://signer.shardsigner.com/restore/`                 | `/restore`                                     |
| `https://<user>.github.io/nostr-shard-signer/portal/`     | Developer registration portal                  |
| `https://<user>.github.io/nostr-shard-signer/llms.txt`    | Docs for AI coding agents                      |

---

## Testing

```bash
npx playwright install chromium firefox webkit   # once
npm test                          # builds the signer, type-checks the npm package, runs Playwright
npm run test:e2e                  # Playwright only, against the existing bunker/dist build
```

The Playwright smoke tests (`tests/`) serve the built signer and `nostr-bridge.js` on fake origins with no real network, and sign in through a fake NIP-07 extension, so they need no clientId. They cover the bridge ↔ signer round trip, login/logout, session restore, the protocol handshake and the npm loader. They run in Chromium; the window.nostr.js test also runs in Firefox and WebKit. Web3Auth sign-in is not covered. CI runs them on every PR (`.github/workflows/test.yml`).

## Publishing the npm package

The `npm/` workspace is the [`nostr-shard-signer`](https://www.npmjs.com/package/nostr-shard-signer) package: `loadNostrBridge()` plus the types. Its `prepack` copies `nostr-bridge.d.ts`, `nostr-bridge-window.d.ts` and `LICENSE` from the repo root, which stay the source of truth. There is no build step.

A release is only needed when the types or the loader change. Changes to `nostr-bridge.js` or the signer go live through the Pages deploy; npm users get them without a new package version.

### Releasing a version

1. **Bump the version** on a branch, together with the change or after it:

   ```bash
   npm version patch --workspace=npm   # 0.1.0 → 0.1.1: fixes, additions
   npm version minor --workspace=npm   # 0.1.0 → 0.2.0: breaking changes (while 0.x)
   ```

   This edits `npm/package.json` and `package-lock.json` only (no git tag). Then run `npm run freeze:bridge`: it keeps this version's copy of `nostr-bridge.js` in `bridgeVersions/`, hosted at `/v/<version>/nostr-bridge.js` once merged. That copy can't change afterwards, so do it last, and put the new hash in "Pin a version of the bridge" (README, `llms-full.txt`). Commit, open a PR, merge. Use npm 11 (`npm install -g npm@11`, or Node 24): npm 10 rewrites the lockfile, dropping its `libc` entries.

2. **Create a GitHub release** from `main`: Releases → Draft a new release → new tag `npm-v<version>` (e.g. `npm-v0.1.1`), target `main`, title `nostr-shard-signer <version>`, notes: the version's entry from the [Changelog](#changelog), behaviour changes first → Publish release.

3. The **Stage npm package** workflow (`.github/workflows/npm-publish.yml`) checks that the tag matches `npm/package.json` and isn't published yet, runs `npm test`, and **stages** the version with provenance: it is uploaded to npm but not public yet. Check the run in the Actions tab; its summary repeats the next step.

4. **Approve it** with your 2FA code. This needs npm 11.19 or newer (`npm install -g npm@11`), logged in with `npm login`:

   ```bash
   npm stage list nostr-shard-signer        # shows the staged version and its <stage-id>
   npm stage download <stage-id>            # optional: inspect the exact tarball
   npm stage approve <stage-id>             # publishes it; asks for 2FA
   ```

   A wrong build can be dropped with `npm stage reject <stage-id>` instead. Then check the version on [npmjs.com](https://www.npmjs.com/package/nostr-shard-signer).

Why staged: CI never holds the right to publish. Even if this repository or the workflow were compromised, nothing reaches npm without a maintainer's 2FA, which matters for a package whose code runs in other people's sites.

Prereleases: a version like `0.2.0-beta.1` (`npm version prerelease --preid beta --workspace=npm`) is staged under the `next` dist-tag, so `npm install nostr-shard-signer` keeps installing the last stable version; testers use `nostr-shard-signer@next`.

A published version can't be changed, and its number can't be reused even after unpublishing (only allowed within 72 hours). Fix mistakes with a new patch version, and mark a bad one with `npm deprecate nostr-shard-signer@<version> "<reason>"`.

### One-time setup (done once per repository)

- **npm:** npmjs.com → nostr-shard-signer → Settings → Trusted publishing → GitHub Actions: user `saintego`, repository `nostr-shard-signer`, workflow `npm-publish.yml`, environment `npm`, permission **stage publish only** (leave publish off; a direct `npm publish` from the workflow then fails with "403 OIDC permission denied for this action"). Under Publishing access, choose "Require two-factor authentication and disallow tokens".
- **GitHub:** Settings → Environments → New environment `npm` (the trusted publisher only accepts runs in it). No required reviewers needed: the 2FA approval on npm is the gate.

### Manual fallback

From an up-to-date `main`, logged in with `npm login` (publishing asks for your 2FA code):

```bash
npm test
npm publish --workspace=npm --dry-run   # what would be uploaded
npm publish --workspace=npm
```

---

<!-- #region self-hosting -->
## Deployment

**Rule for everything on the signer's origin:** never serve a page from the signer's origin that loads script from a URL the visitor can influence (query string, fragment, `document.referrer`, `postMessage` data). Such a script runs as the signer: it can start Web3Auth with any clientId that allowlists this origin, use the signer's passkeys, and read its stored sessions. `tests/static.spec.js` checks `examples/` and `portal/` for this.

### Self-host the signer on Vercel (one click)

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fsaintego%2Fnostr-shard-signer&project-name=nostr-signer&repository-name=nostr-signer)

There are two ways. Both deploy the signer only (`vercel.json`: `scripts/assemble-signer.sh`), with no portal or examples on its origin, and both work in a browser:

- **The button (easiest)** copies this repository to your GitHub account and deploys it. The copy can't be synced with this repository; you can [switch to a fork](#update-a-signer-on-vercel) later.
- **A fork (easy to update)**: [fork this repository](https://github.com/saintego/nostr-shard-signer/fork) on GitHub, then in Vercel choose Add New → Project, pick your fork and deploy. You update it with one button on GitHub.

**Your signer's address** is `https://<project>.vercel.app/nostr-shard-signer`. The address without the path shows a 404: there is no page there. Use a custom domain of its own if you can: the origin holds your users' data, see [#60](https://github.com/saintego/nostr-shard-signer/issues/60).

**Then set up the client ID.** The button doesn't ask for it. Create a project of your own in the [Web3Auth dashboard](https://web3auth.io) (Sapphire Mainnet, key export on); where its client ID goes depends on what the signer is for:

| | A. Your own signer, on any site | B. The signer of your own app |
|---|---|---|
| **For** | You, through ["Use my own signer"](#users-with-a-signer-of-their-own-use-my-own-signer) on sites that use the bridge | Your app's users |
| **Client ID goes in** | Vercel: `VITE_SHARED_CLIENT_ID` | Your page: `NostrBridge.init({ clientId })` |
| **Web3Auth Allowlist URLs** | Only `https://<project>.vercel.app` | `https://<project>.vercel.app` and your app's origin |

**A. Your own signer, on any site**

1. In Vercel, open Project → Settings → Environment Variables and add `VITE_SHARED_CLIENT_ID` with your client ID.
2. Redeploy: the signer reads it only while it's built.
3. On a site, choose "Use my own signer" and enter `https://<project>.vercel.app/nostr-shard-signer`.

Anyone can use such a signer, on your Web3Auth quota: see [Watching the shared project](https://github.com/saintego/nostr-shard-signer#watching-the-shared-project).

**B. The signer of your own app**

Load the bridge from your signer and point it there. Vercel needs no settings:

```html
<script src="https://<project>.vercel.app/nostr-shard-signer/nostr-bridge.js"></script>
<script type="module">
  await NostrBridge.init({
    clientId: "YOUR_WEB3AUTH_CLIENT_ID",
    bunkerOrigin: "https://<project>.vercel.app/nostr-shard-signer",
  });
</script>
```

**Sign in opens "How do you want to connect to Nostr?"** instead of Google, Apple and X: the signer has no client ID. Check the step above, and for A that you redeployed. The hosted signer's client ID doesn't work in your copy.

**Optional settings** (Vercel → Project → Settings → Environment Variables, then redeploy):
- `VITE_ROOT_PUBKEY_HEX`: a registry root key, if you run your own registrar (below). Without it, your signer accepts the origins in your Web3Auth allowlist only.
- `VITE_REGISTRY_RELAYS`: that registry's relays, comma-separated.
- `VITE_POPUP_CONFIRM=always`: sensitive prompts in a window on the signer's origin for every site.
- `VITE_SIGNER_KEY`: the name your users' Evolustr app keys are bound to (default: your signer's origin). Set it before anyone uses app keys, never change it afterwards, and give every origin of your signer the same one.

**Who can obtain your users' keys:** everyone who can change what your Vercel project serves: your GitHub and Vercel accounts, and the build's dependencies. Every push to your copy or fork redeploys it, so protect both accounts with 2FA.

#### Update a signer on Vercel

Your signer doesn't update itself: you decide when, and whether, to take a new version. Updates include security fixes, so ask GitHub to tell you about them: on [this repository](https://github.com/saintego/nostr-shard-signer), choose Watch → Custom → Releases. Important fixes are announced there.

**To update a fork**, open it on GitHub and choose **Sync fork → Update branch**. Vercel deploys it. Your address and settings in Vercel stay, and so do your users' keys, as long as you keep the same client ID. If something breaks, go back to the previous deployment in Vercel → Deployments.

**If you used the button**, switch your Vercel project to a fork once:

1. [Fork this repository](https://github.com/saintego/nostr-shard-signer/fork) on GitHub.
2. In Vercel, open Project → Settings → Git, disconnect the current repository and connect your fork.
3. Open Deployments → Create Deployment, enter `main` and deploy.

### Users with a signer of their own ("Use my own signer")

A user who runs their own copy of this signer, with their own Web3Auth project as its shared project (`VITE_SHARED_CLIENT_ID`), can use it on any site that embeds the bridge ([#72](https://github.com/saintego/nostr-shard-signer/issues/72)). Under Web3Auth's sign-in panel, the widget offers **"Use my own signer"**: the user enters their signer's address, the page reloads, and from then on the bridge frames their signer on that site instead of the site's.

- **Kept per site,** in the page's `localStorage` (`nostr-bridge:signer`), **until the user logs out** of their signer there: the page then reloads with the site's signer, so the next person on a shared browser doesn't sign in through someone else's signer.
- **Visible:** while signed out and during sign-in, the bridge draws a bar above the widget, "Signer: `<host>`", with **"Use site's"** to go back. The bridge draws it, not the chosen signer, so it shows even if that signer is old, broken or hostile. The user's signer also offers "Use this site's signer" under its sign-in panel.
- **The site's `clientId` and `globalLogin` aren't sent to it:** it signs in with the user's own project, so they get their own keys there.
- **Not on Nostr-only pages** (`nostrOnly`), which offer no Google/Apple/X sign-in.
- **A signer that doesn't answer** within 15 s (a mistyped address, or it's down) is forgotten, and the page reloads with the site's signer.
- **Safe for the user by design:** a page or signer that points them to a fake address gets no key, because Web3Auth starts only on the origins in the user's own project's allowlist. Only `https:` addresses are accepted (plain `http:` on `localhost`).
- **Not yet:** a way to keep strangers from using your signer and your Web3Auth quota (a PIN or passkey before sign-in, allowed sites only, alerts): #72 part 2. Only the block list applies today.

### 1. One-time setup

#### a. Generate the root keypair

The root keypair signs all NIP-33 registry events. Keep the private key secret; only the public key is built into `signer.html`.

```bash
node -e "
const {generateSecretKey, getPublicKey} = require('nostr-tools');
const sk = generateSecretKey();
const pk = getPublicKey(sk);
const skHex = Buffer.from(sk).toString('hex');
console.log('ROOT_PRIVATE_KEY_HEX =', skHex);
console.log('ROOT_PUBKEY_HEX      =', pk);
"
```

#### b. Configure the bunker

The root public key is built into the signer; no page can change it. In **Settings → Secrets and variables → Actions → Variables**, add:

| Variable          | Value                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------ |
| `ROOT_PUBKEY_HEX` | The root public key (hex), the `pubkey` from your registrar's `GET /pubkey`. Required: the deploy fails without it |
| `REGISTRY_RELAYS` | Optional, comma-separated relays that host your NIP-33 events. Defaults to `DEFAULT_REGISTRY_RELAYS` in `bunker/src/lib/nostr.ts` |
| `POPUP_CONFIRM`   | Optional. `always` shows sensitive prompts (decrypts, profile and list replacements, deletions, Evolustr app keys, key export) in a popup on the signer's origin for every page, not only in shared sign-in. Pages with their own `clientId` keep them in the iframe otherwise |

The workflows pass them to the build as `VITE_ROOT_PUBKEY_HEX`, `VITE_REGISTRY_RELAYS` and `VITE_POPUP_CONFIRM`. A signer built without a valid root key authorizes domains through the Web3Auth allowlist only, and reports `MISSING_ROOT_PUBKEY` for the others.

`DEFAULT_PUBLISH_RELAYS` in `bunker/src/lib/nostr.ts` sets the relays that profiles are read from and profile updates are sent to (the user can change them in Settings). Each identity's own write relays from its relay list (NIP-65, kind 10002) are added to both (#170), up to 10.

The bunker is a Vite + React + TypeScript app. Build it with:

```bash
cd bunker && npm install && VITE_ROOT_PUBKEY_HEX=<hex> npm run build
```

The deploy workflow builds it with `SIGNER_BASE=/` and publishes it (`scripts/assemble-signer.sh`) to its own Cloudflare Pages project, `shardsigner` (`SIGNER_PAGES_PROJECT` in `deploy.yml`), whose custom domain is the signer's origin. Other builds keep the path `/nostr-shard-signer/`.

#### c. Create the Cloudflare KV namespaces (once)

```bash
cd registrar
npm install

wrangler kv:namespace create "REGISTRY_KV"
# → Copy the returned id into wrangler.toml  binding = "REGISTRY_KV"
wrangler kv:namespace create "CHALLENGES_KV"
# → Copy the returned id into wrangler.toml  binding = "CHALLENGES_KV"

# Store the private key as a Cloudflare secret — never commit it
wrangler secret put ROOT_PRIVATE_KEY_HEX
# → Paste ROOT_PRIVATE_KEY_HEX when prompted
```

#### d. Add GitHub repository secrets

In **Settings → Secrets → Actions**, add:

| Secret                  | Value                                               |
| ----------------------- | --------------------------------------------------- |
| `CLOUDFLARE_API_TOKEN`  | Cloudflare API token with `Workers:Edit` and `Cloudflare Pages: Edit` permissions |
| `CLOUDFLARE_ACCOUNT_ID` | Your Cloudflare account ID                          |

#### e. Enable GitHub Pages

In **Settings → Pages**, set source to **GitHub Actions**.

#### f. Update the portal registrar URL and client ID

In `site-config.js` (used by the portal and `examples/evolustr.html`), set your Worker URL, the portal's own Web3Auth client ID and your signer's origin:

```js
registrarUrl: "https://nostr-shard-registrar.__ACCOUNT__.workers.dev",
portalClientId: "YOUR_PORTAL_CLIENT_ID",
signerOrigin: "https://signer.example.com",
```

#### g. The signer's domain

After the first deploy, open the Cloudflare Pages project `shardsigner` → **Custom domains** and add the signer's hostname (a domain used only for the signer and its own static pages, #92). Then list `https://<that hostname>` in the Web3Auth allowlists: the shared project's (only that), the portal's and every own `clientId`'s, and set `DEFAULT_SIGNER_ORIGIN` in `registrar/web3authAllowlist.js` (or `SIGNER_ORIGIN`) and `DEFAULT_BUNKER_ORIGIN` in `nostr-bridge.js` and `npm/index.js`.

### 2. Automated deploy (push to `main`)

After the one-time setup, every push to `main` automatically:

1. Deploys the signer (`signer.html`, `/restore`, their assets and `nostr-bridge.js`) to the Cloudflare Pages project `shardsigner`
2. Then publishes the portal, docs, examples, `site-config.js` and a copy of `nostr-bridge.js` to GitHub Pages; `signer.html` and `restore/` there only say where the signer went
3. Deploys `registrar-worker.js` to Cloudflare Workers

```
https://signer.shardsigner.com/nostr-bridge.js                 ← the bridge
https://signer.shardsigner.com/signer.html                     ← the signer
https://<user>.github.io/nostr-shard-signer/portal/            ← developer portal
```

### PR previews

Pull requests from this repo are built and deployed to Cloudflare Pages (`.github/workflows/preview.yml`) at one shared https URL, which the workflow posts as a PR comment. A preview serves the signer and the site together under `/nostr-shard-signer/`, with a test Web3Auth project for shared sign-in: never add a preview origin to a production `clientId`'s allowlist or to the shared project. The registry refuses localhost, so use this URL to test signer changes. One-time setup:

- Give `CLOUDFLARE_API_TOKEN` the **Cloudflare Pages: Edit** permission as well.
- Add the preview origin to every clientId you test with, including the portal's own: use the portal's **Register** tab with the same clientId, signed in with the key that owns it. That adds the domain. Don't use **Update Domains**, which replaces the whole list. Also add the origin to the Web3Auth Allowlist URLs.

All PRs share the URL, so the most recent push wins. The preview uses the production registrar Worker.

<!-- #endregion self-hosting -->
<!-- #region own-project -->
### 3. Register your first clientId

**Option A — Portal UI** (recommended)

Open `https://<user>.github.io/nostr-shard-signer/portal/`, connect your Nostr key (Alby or any NIP-07 extension), fill in your `clientId` and domain, and click **Register**. Your key signs once, to prove the npub is yours.

**Option B — curl**

Two requests, like `/update`: the first returns a nonce; sign a kind-27235 event (NIP-98) whose content is that nonce, with a `u` tag for the endpoint's URL and a `method` tag `POST`, with the npub's key, and send the same body again with `nonce` and `signedEvent`. The tags make it a login for this request only: a NIP-98 event signed for another service, such as a media upload, is refused ([#324](https://github.com/saintego/nostr-shard-signer/issues/324)).

```bash
curl -X POST https://nostr-shard-registrar.<account>.workers.dev/register \
  -H "Content-Type: application/json" \
  -d '{
    "clientId": "YOUR_WEB3AUTH_CLIENT_ID",
    "npub":     "npub1yourpublickey...",
    "domain":   "https://yourapp.com"
  }'
# → { "ok": true, "nonce": "…", "expiresIn": 300 }; then the same body plus "nonce" and "signedEvent"
```

A successful response returns the Nostr event ID of the published NIP-33 record:

```json
{ "ok": true, "event": "abc123...", "published": 3, "total": 3 }
```

### 4. Integrate `nostr-bridge.js` into your app

For a self-hosted signer, pass `bunkerOrigin`. Without it, the bridge uses the hosted signer. The signer uses the registry it was built with (`ROOT_PUBKEY_HEX`).

```html
<!-- In your parent app's <head> -->
<script src="https://cdn.yourdomain.com/nostr-bridge.js"></script>
<script>
  NostrBridge.init({
    clientId: "YOUR_WEB3AUTH_CLIENT_ID",
    bunkerOrigin: "https://bunker.yourdomain.com", // your self-hosted signer
    layout: "floating", // or "in-place"
    buttonSize: "standard", // or "large_social_grid"
    forceIframe: false, // true = skip native extension check
    poweredBy: true, // false = hide the "Powered by nostr-shard-signer" link on the sign-in sheet
    locale: "es", // the widget's language, if the signer has it (default: the browser's, then English)
    theme: "auto", // light or dark: "auto" (the system's, default), "light" or "dark"; NostrBridge.setTheme() changes it later
    signInUi: "panel", // shared sign-in: Web3Auth's panel in the widget, or "buttons" (the signer's own, in its window)
    permissions: ["chats", "marmot", "sync"], // permission groups the app needs, asked together once (see Permission groups)
    appSettings: true, // "More" next to the widget's tabs opens your page's own settings (see below)
  });
</script>
```

**App settings** ([#221](https://github.com/saintego/nostr-shard-signer/issues/221)): with `appSettings: true`, the profile panel has *More* next to its tabs (with an extension or bunker, which have no tabs, at the top). Clicking it closes the widget and fires an event on your page, which shows its own settings in the same place:

```js
window.addEventListener("nostr-bridge:app-settings", (e) => {
  const { left, top, width, height } = e.detail; // where the open widget was, a DOMRect
  openMySettings({ left, top, width, height });
});
```

The signer never shows your settings or your text: the button's label is its own. The button is in the panel of signed-in users only, so keep a way to your settings on the page too.

`NostrBridge.openPanel()` is the way back: it opens the widget's panel, as a click on the avatar does (signed out, it's the same as `login()`). Close your own panel first, e.g. from an "Accounts" tab in it:

```js
accountsTab.onclick = () => {
  closeMySettings();
  NostrBridge.openPanel();
};
```

`window.nostr` is installed once `NostrBridge.init()` resolves (await it). Calls made before the iframe reports its auth state are queued automatically.

```js
// After `await NostrBridge.init(...)` — queued if the iframe hasn't reported AUTH_STATE yet
const pubkey = await window.nostr.getPublicKey();
const signed = await window.nostr.signEvent({
  kind: 1,
  content: "Hello Nostr!",
  tags: [],
  created_at: Math.floor(Date.now() / 1000),
});
```

---

## Updating Allowed Domains

**Option A — Portal UI** (recommended)

Open the developer portal, switch to the **Update Domains** tab, enter your `clientId`, add/remove domains, and click **Sign & Update**. The portal fetches the nonce, prompts your Nostr extension to sign it (kind 27235), and submits the proof — no terminal needed.

**Option B — curl**

```bash
# Phase 1: request a nonce
NONCE=$(curl -s -X POST https://<worker>/update \
  -H "Content-Type: application/json" \
  -d '{"clientId":"YOUR_CLIENT_ID","npub":"npub1..."}' | jq -r .nonce)

# Phase 2: sign the nonce with your Nostr key (using nak or any NIP-01 signer),
# as a NIP-98 login for this request: the u and method tags are required (#324)
SIGNED=$(nak event --kind 27235 --content "$NONCE" \
  -t u=https://<worker>/update -t method=POST --sec <your_nsec>)

# Submit the update with the signed event
curl -X POST https://<worker>/update \
  -H "Content-Type: application/json" \
  -d "{
    \"clientId\":    \"YOUR_CLIENT_ID\",
    \"nonce\":       \"$NONCE\",
    \"domains\":     [\"https://yourapp.com\", \"https://staging.yourapp.com\"],
    \"signedEvent\": $SIGNED
  }"
```

The nonce is stored in `CHALLENGES_KV` with a 5-minute TTL and deleted after use.

---

<!-- #endregion own-project -->
## Communication Protocol
<!-- #region protocol -->

### Blocking a site from shared sign-in

Shared sign-in is open to every origin, and Web3Auth bills the shared project for every site's users. To take it away from one site without turning it off for everyone (`SHARED_MODE_ON`), block that site's origin. Its page then gets `SIGNER_HELLO.oauth === "none"` and the warning `SHARED_BLOCKED`; extension and bunker sign-in keep working there. Entries are origins (`https://evil.example`) or `*.example.com` for every subdomain of a host.

- **Without a deploy (preferred):** publish a list signed with the registry root key. The signer reads the newest one from the registry relays, in shared mode only, while Web3Auth starts (at most 3 s; without an answer it uses the built-in list only). Each publish replaces the whole list:

  ```bash
  ROOT_PRIVATE_KEY_HEX=<hex or nsec> node scripts/publish-blocklist.mjs https://evil.example '*.bad.example'
  ROOT_PRIVATE_KEY_HEX=<hex or nsec> node scripts/publish-blocklist.mjs --clear     # unblock every site
  ```

  `--dry-run` prints the signed event without publishing; `--relays wss://a,wss://b` (or `REGISTRY_RELAYS`) picks the relays, by default the signer's `DEFAULT_REGISTRY_RELAYS`. Use the same key the registrar holds as `ROOT_PRIVATE_KEY_HEX`. The event is kind 30078 with `d` = `nostr-shard-signer:shared-blocked`; the colon keeps it apart from registry entries, since the registrar refuses colons in a clientId.
- **Built in:** `SHARED_BLOCKED_ORIGINS` in `bunker/src/lib/shared.ts`, or `VITE_SHARED_BLOCKED_ORIGINS` (comma-separated) at build time. Needs a deploy; applies even when the relays can't be reached.

What it can't do: the embedding origin is known reliably (`ancestorOrigins`), but a blocked operator can move to another domain. Counting users per site ([#32](https://github.com/saintego/nostr-shard-signer/issues/32)) is what makes limits real.

### Watching the shared project

Whoever can edit the shared project's Web3Auth allowlist could add a page of their own and obtain shared-mode users' keys. Two checks read the project's public configuration (the one Web3Auth's SDK reads: allowlist and key export):

- **In the signer (canary):** before a new shared sign-in, in the widget and in the sign-in window, the signer reads the configuration once per page. If the allowlist lists a site other than the signer's own address (and `VITE_SHARED_EXPECTED_ORIGINS`, comma-separated, at build time), or key export is off, it shows "Sign-in paused" and starts no sign-in. Sites already signed in keep working. If the configuration can't be read within 5 s, sign-in goes on. Previews only log it (their test project also lists the check kit), unless built with `VITE_CANARY=enforce`.
- **Outside (monitor):** the workflow `Shared project monitor` runs `scripts/checkSharedProject.mjs` every 6 hours and fails, so GitHub emails you, when a project's allowlist differs from `scripts/sharedProjectExpected.json` (a site added or missing), key export is off, or a listed sign-in connection changed or another joined its group (a new sign-in method in a group of its own is only reported: it gives new accounts). It checks the production project (`SHARED_CLIENT_ID`) and the preview's (`PREVIEW_SHARED_CLIENT_ID`), each skipped while unset. Change the expected list in the same PR as an intended allowlist change. Scheduled workflows run from the default branch only. In a fork, turn them on in the Actions tab. GitHub turns them off after 60 days without commits in a public repository; turn the workflow back on there.

### Versioning

The bridge passes its protocol version in the iframe URL (`signer.html?protocol=1&…`; bridges from before the handshake send none and speak 1). The signer answers `{ type: "SIGNER_HELLO", protocol }`, or, for a version it doesn't support, shows an error and posts `SIGNER_ERROR` with code `PROTOCOL_UNSUPPORTED`. Bump `PROTOCOL_VERSION` in `nostr-bridge.js` on breaking message changes, and keep the old version in the signer's `SUPPORTED_PROTOCOLS` while bridges speaking it may still be pinned or cached (jsDelivr, copies, older npm loaders on self-hosted signers).

Separately, `NostrBridge.apiVersion` versions the page-facing API that `nostr-bridge.d.ts` describes; the npm package's loader warns when it differs from the version its types describe.

### UI/State (custom schema, iframe → parent)

| Message                                                        | When sent                              |
| -------------------------------------------------------------- | -------------------------------------- |
| `{ type: "SIGNER_PING", nonce: string }` | Firefox only, before anything else: the signer checks that this page embeds it. `nostr-bridge.js` answers `{ type: "SIGNER_PONG", nonce }`; a page that loads the signer some other way must too, within 2 s, or the signer reports `NOT_EMBEDDED` |
| `{ type: "SIGNER_HELLO", protocol: number, oauth: "own"\|"shared"\|"none" }` | On load, once the protocol is accepted. `oauth`: the page's own `clientId`, [shared sign-in](#shared-sign-in-no-clientid), or no Google/Apple/X sign-in (signers from before shared sign-in don't send it) |
| `{ type: "AUTH_STATE", loggedIn: bool, pubkey: string\|null, settled?: true }` | On iframe load (passive session check). `settled: true` with `loggedIn: false`: the signer finished restoring and has no session for this page, so a page that saved one stops waiting for it (otherwise it waits up to 10 s) |
| `{ type: "AUTH_SUCCESS", pubkey: string }`                     | After user completes OAuth flow        |
| `{ type: "RESIZE", state: "button"\|"avatar"\|"modal" }`       | On every view transition               |
| `{ type: "OPEN_APP_SETTINGS" }`                                | The user clicked *More* (only with `appSettings: true`), just before the widget closes. Nothing else is sent; the bridge fires `nostr-bridge:app-settings` on the page |
| `{ type: "EVOLUSTR_SIGN", requestId, event }`                  | Extension/bunker mode: the signer asks the bridge to sign its Evolustr vault (kind 30078, `d` starting `evolustr:v1:signer:`); the bridge answers `{ type: "EVOLUSTR_SIGN_RESULT", requestId, event \| error }` |

### UI control (custom schema, parent → iframe)

| Message                  | Sent by                 | Effect                                       |
| ------------------------ | ----------------------- | -------------------------------------------- |
| `{ type: "OPEN_LOGIN" }` | `NostrBridge.login()`   | Opens the sign-in modal (as the button does) |
| `{ type: "OPEN_PANEL" }` | `NostrBridge.openPanel()` | Opens the profile panel at its first tab, only from the avatar: ignored while the signer asks something or has a window open. Its buttons are guarded ([Security model](#security-model)) |
| `{ type: "LOGOUT" }`     | `NostrBridge.logout()`  | Logs out of Web3Auth, replies `AUTH_STATE`   |
| `{ type: "RETURNING", returning: bool, provider: string\|null }` | `nostr-bridge.js`, on `SIGNER_HELLO` | Repeats the address's `returning=` and `provider=` (#149): a restored tab can reload the frame at an earlier address, from before the sign-in (#277). Only the Sign in button's label, and readying the provider's window |

### Crypto requests (NIP-46 RPC, parent → iframe)

```jsonc
// Request
{ "id": "req_0", "method": "sign_event", "params": ["<stringified_unsigned_event>"] }

// Success response
{ "id": "req_0", "result": "<stringified_signed_event>", "error": null }

// Rejection
{ "id": "req_0", "result": null, "error": "User rejected request" }
```

Supported methods: `get_public_key`, `sign_event`, `nip04_encrypt`, `nip04_decrypt`, `nip44_encrypt`, `nip44_decrypt`, and the [Evolustr](#evolustr-app-data-keys) methods `evolustr_capabilities`, `evolustr_get_wrap_key`, `evolustr_enroll_passkey` (no timeout; they may wait for a click in the signer)

### Evolustr: app data keys

The signer implements the [Evolustr Signer API](https://github.com/saintego/evolustr) (its SPEC §5): `window.nostr.evolustr` gives each app its own key for its encrypted data, derived in the signer iframe from a secret the app never sees. Other apps can't read that data, even with permission to sign or decrypt. It works with Web3Auth login and with an extension or bunker.

- **The app is the page's origin** (`event.origin` in the iframe), never anything the page sends. Apps on a known nsite gateway (`<npub>.nsite.lol`) are identified by their npub.
- **The user approves each app** in the signer, once per site; Settings → *App data keys* lists them. With an extension or bunker, the list also follows the user to other devices: it is kept in Evolu under a key the signer derives from its own Evolustr secret (Evolustr's host secret for `nostr-shard-signer/v1/settings`, which no app can obtain), and comes back once the signer passkey unlocks that secret. Forgetting an app forgets it on every device.
- **Protection of the signer's secret:** with Web3Auth, the user chooses on first use between their login (the nsec; the owner of the Web3Auth project could then derive the app keys too) and a passkey. With an extension or bunker, a passkey is required, and the signer's encrypted vault event is signed by the extension or bunker through the bridge.
- **App keys don't depend on the signer's address** (#154): the signer's vault and every app wrap are bound to a fixed name, `https://signer.shardsigner.com` (`signerKey`, `lib/signerKey.ts`), on every origin of the hosted signer, so a second origin (#92) opens the same app data. A self-hosted copy uses its own origin, or `VITE_SIGNER_KEY`. **Passkeys do depend on it** (`rpId`): on another origin, users add a passkey again.
- **Passkeys** run inside the iframe where the browser allows it (the bridge sets `allow="publickey-credentials-get; publickey-credentials-create"`), otherwise in a popup on the signer's origin, opened from a click in the signer.
- **Vault events** (kind 30078 with a `d` tag starting `evolustr:`) always ask, with one exception (Evolustr SPEC §5.5 rule 2, evolustr #76): with *Syncing its data* allowed for the site, an update that only adds wraps to **that app's own** vault is signed without a question. The signer computes the app from the page's origin, reads the current vault from every relay, and checks that every wrap, the mode and the header are unchanged (`checkVaultUpdate` in `@evolustr/signer`). The decrypt that opens the vault is silent only for ciphertext found in that vault whose plaintext, checked in the signer before the page gets it, is a v2 data secret naming that app and matching its vault (`checkVaultSecret`, evolustr #79, #287): a site that copies another app's ciphertext into its own vault gets a question with the warning about data encrypted to yourself (#63). So turning on sync takes one approval (#241). **With an extension or bunker, the extension signs them, not the signer** (the page's `signEvent` goes to it), so its own permissions decide: an extension told to always allow a site lets that site replace the user's vault event without asking, which can lock the user out of their app data (it still can't read app keys, which need the signer passkey). The widget's profile panel warns these users, under App data keys (#205). Refusing these events in the bridge wouldn't help: Evolustr has to keep working with extensions, and a hostile page can call the extension directly.

The code comes from npm: `@evolustr/signer` and `@evolustr/core`, pinned to an exact version in `bunker/package.json` (#53). It runs next to the user's keys, so read each update's changes before merging it; Dependabot opens them one by one, outside the grouped updates.

### Permission groups

([#272](https://github.com/saintego/nostr-shard-signer/issues/272)) The signer recognizes what a request is for and asks by group, in plain words. Apps keep using NIP-07: there is no new API. Each group has two levels, **Create** (new events, and replaceable data where none exists yet) and **Replace or delete** (changing what's there). For each site and identity, each level is **Allow** (no question), **Ask** (a question per request, worded by group), **Deny** (refused at once with `Refused: not allowed on this site`), or not set (the first request asks for the group: Allow, Ask each time or Deny).

**In Settings** ([#295](https://github.com/saintego/nostr-shard-signer/issues/295)) each group has one Allow / Ask / Deny, for both its levels. "Each kind" unpacks a group into its kinds, by action where they differ (private chats: send, read), each with the same choices; "Show each kind for every group" unpacks them all. A kind's own setting comes before its group's. A group whose kinds differ has none of the three selected and is marked **Mixed**, with what differs; picking a choice there sets all its kinds. Not set says what it does now: asks the first time, or, on a trusted site in its first week, allowed when used. Changing what other apps wrote is shown with Posting, Lists and Profile, always asking. A declared group not used yet is marked. An Allow not used for 3 months goes back to Not set (each use dates it again, at most weekly).

| Group | Create | Replace or delete |
| ----- | ------ | ----------------- |
| Posting | kinds 1, 6, 7, 16, 1111, 30023, 30818, 31922, 31923, 31925 | replacing this site's own posts; deleting (5) events this site signed |
| Lists and app data | a new NIP-51 list, entries added to one, app data (30078) at a new address | removing entries or replacing app data this site wrote (the trust rule below) |
| Private chats (NIP-17) | sealing (13); decrypting a seal or the message inside one (any kind the other person wrote, deletions and edits included; of the user's own copies, messages, reactions, deletions, edits, and hide, mute and app data in a chat: 43, 44, 78); relay logins to the user's inbox relays (10050) | — |
| Encrypted group chats (Marmot) | this device's key (450), key packages (443, 30443); reading a device link the user's other devices sent them (4459, NIP-44 to the user's own key, [#299](https://github.com/saintego/nostr-shard-signer/issues/299)) | — |
| Syncing its data | this app's Evolustr key, a first or additive update of its own vault, the decrypt that opens it (a v2 secret for this app, #287); reading back what this site encrypted to the user (NIP-44 to the user's own key, marked when the signer encrypted it, #294) | — |
| Profile and contacts | a first profile, follow list or relay list (0, 3, 10002) | replacing a profile or follow list this site wrote |
| Uploads | Blossom auth (24242) to upload, get or list; NIP-98 (27235) to known media hosts (nostr.build) | Blossom delete |
| Logins | per host: relay logins (22242), and NIP-98 to any other host | — |

**Defaults.**

- **Posting** is allowed on every site until the user changes it; the avatar shows it (below).
- **The account's own site**, shown as a **trusted site** (where the identity was made, recorded in the account list, never claimed by a page): for a site-only account (the site's own `clientId`), everything is allowed: the site's owner can get the key anyway. For a global account, every group the site uses in its first week is allowed; after that a new group asks once there. Once another site uses the identity, the own site's **chats** and **Marmot** permissions ask once again ("This account is now also used on B. Keep letting A read all your private chats?"). The user can trust another site the same way ("Trust {site}" in Settings, confirmed in the signer's own window). Settings and that question list what a trusted site may do under "What a trusted site may do", closed until opened. If the record of where it was made is missing, no site is own.
- **Other sites:** nothing is set. Chats, Marmot and sync ask in the signer's popup; the chat question names the other sites that can read these chats.

**Always asked, whatever the settings** (in the popup with shared sign-in): replacing or deleting what another site wrote (lists, app data, posts, another app's vault); changing where things go: replacing a relay list (10002, 10050, 10051), or creating a first one on a site that isn't own; a request to vanish (62); decrypts that are neither chat, a Marmot device link, this app's vault, nor what this site encrypted to the user itself (data from before the mark, or written elsewhere, asks; the question names the kind of event inside, when there is one, #299); vault updates that drop or change a wrap; an identity whose key is also used elsewhere (exported, brought over), for replaceable data.

**Refused:** events dated more than 5 minutes ahead; kind 5 aimed at an Evolustr vault or another key's address (the signer's own records); an event whose `pubkey` isn't the active identity.

**Not grouped:** kinds the signer has no group for (zap requests 9734, NIP-29 moderation 9000–9020, channel messages 42, …) keep a question per kind, with "Don't ask again" for the kind on this site; `nip04_encrypt` asks; `get_public_key` and `nip44_encrypt` don't.

**After three refusals in a row** for a group on a site, the next question's main button is "Stop asking this site" (Deny, changeable in Settings).

**"Ask each time"** is a text button under Allow and Deny, with a hint that it can mean many questions (a chat asks for every message) ([#283](https://github.com/saintego/nostr-shard-signer/issues/283)). After it, each request of the group asks on its own, with a secondary "Allow all: {group}" that sets the group to Allow and lets the waiting requests of that group through ([#279](https://github.com/saintego/nostr-shard-signer/issues/279)). Requests that always ask don't offer it.

**Declared permissions** ([#286](https://github.com/saintego/nostr-shard-signer/issues/286)): an app can name the groups it needs, `NostrBridge.init({ permissions: ["chats", "marmot", "sync"] })` (or `data-permissions="chats,marmot,sync"`). It also takes NIP-46 permission strings, so an app declares its needs the same way for a bunker: `sign_event:<kind>` counts as that kind's group, `nip44_decrypt` and `nip04_decrypt` as private chats. Logins (per host) can't be declared, unknown entries are ignored and at most 20 are read. Nothing is asked up front: with the first group question on the site, the declared groups that are still unset join it on the same screen, so a later restore asks nothing. Every unset declared group joins, also those a trusted site would allow in its first week, so Settings show the answers; one that belongs in the popup moves the whole question there ([#294](https://github.com/saintego/nostr-shard-signer/issues/294)). The page only picks from the signer's groups: the signer words the question, every group can be unticked, and requests that always ask still ask. Extensions and bunkers ignore it.

**Several groups at once** ([#285](https://github.com/saintego/nostr-shard-signer/issues/285)): while a group's question is open, a request for another group (same identity) joins it, in the widget or in the open popup, without waiting. The screen lists each group with Allow and Deny ([#297](https://github.com/saintego/nostr-shard-signer/issues/297)): chats, Marmot and sync on a site that isn't trusted have neither selected, and **Allow selected** waits until each has one (again when one joins); other groups start with Allow. Clicking the selected choice again leaves the group not set: its requests are rejected with `User rejected` this time and it asks again later. Then **Allow selected** (each group as chosen), **Deny all**, or "Ask each time" for all of them ([#295](https://github.com/saintego/nostr-shard-signer/issues/295)). Each answer is kept per group. Requests that ask on their own (a redirect, another app's data, deleting what the site didn't publish) and passkey prompts stay separate questions. A question that belongs in the popup moves the whole question there: the widget then offers to review it in the signer's window, and answers for those groups come only from there. When the list grows, Allow waits again before it takes a click. This only gathers requests the app starts together: an app that waits for each answer before its next request still asks one group at a time.

**Seeing what happened.** The avatar's border turns while the signer signs or decrypts, and on a site that isn't the account's own, a dot shows the first time a permission is used without a question (a site's first post, its first upload…), not each time; a click opens **Activity**, which lists what this site signed (with "first at this address" for data it created) and a line per other site. Settings lists each group's setting (each kind's on demand), the sites that can read the identity's chats, and the chat devices (450) the site added: those stay in the user's groups until another of their devices removes them.

**Where it's kept.** With the global account, in its **grants store**: an Evolu owner `HKDF(root, "nostr-shard-signer/v1/grants")`, handed to every site with its grant, so each site's widget sees what other sites may do and the choices follow the user to other devices. It also holds the trust rule's records (below) and the Activity log (the last 200 requests per site). A copy of one site's storage therefore also shows the account's other sites and their permissions. Site-only accounts keep them on the device, in that site's storage.

**Per kind** replaced the old Advanced mode (a question per kind, as before #272) and its per-kind settings ([#295](https://github.com/saintego/nostr-shard-signer/issues/295)). The old "Trust {site}" for lists and app data is gone too: replacing what other apps wrote always asks. Kinds without a group still ask per kind, and their "Don't ask again" ticks are listed in Settings.

**Extensions, bunkers and NIP-46.** With an extension or a bunker (Amber, nsecBunker…), the bridge calls the user's own signer, whose rules apply (D20): none of this applies. The signer itself answers pages only through `window.nostr`; it doesn't serve NIP-46 connections.

**The trust rule: replaceable and addressable data** (lists, bookmarks, app data, kinds 10000–19999 and 30000–39999) counts as this site's own, and goes by its group, only when the site may replace what's there ([#61](https://github.com/saintego/nostr-shard-signer/issues/61)); otherwise it asks:

- nothing exists yet at that address, or the event now on the relays (the signer's and the user's NIP-65 write relays) is the one this site signed last; if the relays don't answer, it asks;
- lists (NIP-51) may only add entries, or remove entries this site added itself (an entry already in the list doesn't count); private entries are decrypted and compared, and it asks if they can't be;
- mute lists, block lists and follow sets, and any `expiration` tag, always ask;
- bookmarks that keep the same content and only add tags are fine.

---

<!-- #endregion protocol -->
## Registrar API Reference
<!-- #region registrar -->

### `POST /register`

Claim a clientId, with proof that you hold the npub's key (two phases, as `/update`). The first signed claim wins; the same npub can add more domains. The domain and the signer origin (`SIGNER_ORIGIN`, default `https://signer.shardsigner.com`) must be in the clientId's Web3Auth Allowlist URLs; `/update` checks every domain the same way.

- **Web3Auth's settings unreadable:** `/register` and `/update` answer `503` ("try again later"); sites already registered keep working. Emergency switch for the operator: the Worker variable `ALLOW_UNCHECKED = "true"` accepts them without that check, with a `note` saying so.
- **Registrants named by the project owner:** an allowlist entry `https://<npub>.nostr-registrant.invalid` names that npub. Only the project owner can edit the allowlist, so such an npub may claim the clientId even over another npub's claim; once a project lists any, only those npubs can claim it.

```jsonc
// Phase 1
{ "clientId": "string", "npub": "npub1...", "domain": "https://app.example.com" }
// → 200 { "ok": true, "nonce": "<64 hex>", "expiresIn": 300 }

// Phase 2: the same, plus
{ "nonce": "<nonce>", "signedEvent": { /* kind 27235, content = nonce, tags u = <registrar>/register and method = POST, signed by the npub */ } }

// 201 Created (200 when the registrant adds a domain)
{ "ok": true, "event": "<nostr_event_id>", "published": 3, "total": 3 }

// 403 — domain or signer origin missing from the Web3Auth allowlist
{ "error": "Add https://app.example.com to this clientId's Allowlist URLs in the Web3Auth dashboard (Project Settings → Domains), then retry." }

// 404 — no Web3Auth Sapphire Mainnet project with this clientId
{ "error": "Web3Auth has no Sapphire Mainnet project with this clientId. ..." }

// 403 — signed by another key; or the project owner named other registrants
// 409 Conflict — already claimed by another npub (the error explains the registrant marker)
// 503 — Web3Auth's settings can't be read right now
```

### `POST /update` (two-phase)

**Phase 1** — request a nonce (omit `nonce` and `signedEvent`):

```jsonc
// Request
{ "clientId": "string", "npub": "npub1..." }

// Response
{ "ok": true, "nonce": "<64 hex chars>", "expiresIn": 300 }
```

**Phase 2** — submit the update with proof:

```jsonc
// Request
{
  "clientId":   "string",
  "nonce":      "<64 hex chars from Phase 1>",
  "domains":    ["https://app.example.com"],
  "signedEvent": { /* signed kind:27235 event with content = nonce, tags u = <registrar>/update and method = POST */ }
}

// Response
{ "ok": true, "event": "<nostr_event_id>", "domains": [...], "published": 3, "total": 3 }
```

Nonces are stored with a 5-minute TTL and consumed on first use.

---

### Registry sync, `GET /health` and `POST /sync`

Relays don't sync with each other and can lose data, so the registrar keeps every registry event it publishes in `REGISTRY_KV` as well. A daily cron (`[triggers]` in `wrangler.toml`) reads all relays in `RELAY_URLS`, keeps the newest event per clientId, stores any event missing from KV, and re-sends the signed event to every relay that lacks it. Adding a relay to `RELAY_URLS` therefore fills it on the next run.

`GET /health` returns the last run's report:

```jsonc
{
  "status": "ok",                 // "degraded": a registration is on fewer than 3 relays, or under half the relays are reachable
  "checkedAt": "2026-09-25T07:44:43.716Z",
  "registrations": 5,
  "kvBackfilled": 0,              // events found on relays but not yet in KV
  "relaysReachable": "5/5",
  "relays": [{ "url": "wss://nos.lol", "reachable": true, "missing": 2, "repaired": 2 }],
                                  // "rejected": ["<relay's reason>"] when a relay refused a re-send,
                                  // "dropped": n when it answered OK but doesn't return the event
  "underReplicated": []           // [{ clientId, copies }]
}
```

`POST /sync` runs the sync immediately (at most once every 5 minutes) and returns the same report. Neither endpoint needs auth; a sync only re-sends events the root key already signed.

```bash
# Hosted registrar; self-hosted: use your Worker URL
curl -s -X POST https://nostr-shard-registrar.nostr-shard-signer.workers.dev/sync   # repair relays now
curl -s https://nostr-shard-registrar.nostr-shard-signer.workers.dev/health         # last report
```

**When to run it:** the widget shows only the Nostr-signer button (no Web3Auth sign-in) and the host page's console logs `DOMAIN_NOT_REGISTERED` for a domain you did register. The signer found the registration on none of the registry relays it could reach, usually because the relays that held it dropped it or are down. Run `POST /sync`, then check `underReplicated` is empty.

**Choosing relays:** a relay that always reports `missing` with `repaired: 0`, or lists `rejected` reasons or `dropped`, doesn't keep these events; one that stays `reachable: false` is down. Replace either in `RELAY_URLS` (and `DEFAULT_REGISTRY_RELAYS` in `bunker/src/lib/nostr.ts`). Dead relays also slow the signer: it waits for every relay (up to 8 s) before the final authorization answer.

<!-- #endregion registrar -->
<!-- #region hardening -->
## Production Hardening Checklist

**One-time setup**

- [ ] Set the repository variable `ROOT_PUBKEY_HEX` (and optionally `REGISTRY_RELAYS`)
- [ ] Run `wrangler secret put ROOT_PRIVATE_KEY_HEX` — never commit the private key
- [ ] Create both KV namespaces (`REGISTRY_KV`, `CHALLENGES_KV`) and update `wrangler.toml` IDs
- [ ] Add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` as GitHub repository secrets
- [ ] Enable GitHub Pages (Settings → Pages → Source: GitHub Actions)
- [ ] Update `registrarUrl` (and `portalClientId`) in `site-config.js`
- [ ] Shared sign-in: set `VITE_SHARED_CLIENT_ID` to a Web3Auth project of your own whose allowlist lists only your signer's origin (`SHARED_CLIENT_ID` in `bunker/src/lib/shared.ts` is the hosted signer's, used only on its origins), or leave it empty for none; list that origin in `scripts/sharedProjectExpected.json` (`production`)

**After first deploy**

- [ ] Pass `bunkerOrigin` (your signer's origin) to `NostrBridge.init()` — otherwise the hosted signer is used
- [ ] Add SRI hashes to CDN `<script>` tags in `signer.html`
- [ ] Restrict `Access-Control-Allow-Origin` in `registrar/responses.js` to your admin origins
- [ ] Configure `REGISTRY_RELAYS` in `signer.html` to relays you control or trust
- [ ] Set up Cloudflare Rate Limiting rules on the registrar endpoints
- [ ] Configure your Web3Auth dashboard verifiers to match your `clientId`

<!-- #endregion hardening -->
## 🚧 Known Issues & TODOs

If you are contributing or using this in production, please be aware of the following architectural quirks currently being worked on:

- [ ] **Extension Override Lockout:** If a user has a NIP-07 extension installed (like Alby), the bridge detects it and completely skips the Web3Auth iframe. Currently, if an Alby user _wants_ to log in with Google, there is no UI toggle to let them do so.
  - **Workaround:** Parent apps must manually implement two login buttons and call `NostrBridge.init({ forceIframe: true })` to bypass the extension check.

---

## Changelog
<!-- #region changelog -->

Changes to `nostr-bridge.js` and the signer reach every page that loads them from the hosted signer, without a release on the page's side. Behaviour changes are listed first. Each npm release copies its entry into the GitHub release notes.

### Unreleased

**Added:**

- When the user's browser extension (Alby, nos2x…) stops answering, the widget says so after 15 seconds and offers to sign in another way, for example with Amber ([#327](https://github.com/saintego/nostr-shard-signer/issues/327)). Requests aren't cancelled. An extension that doesn't answer when the user comes back to the tab no longer signs them out.

**Changed:**

- `window.nostr.js` 0.8.1 instead of 0.7.0 ([#326](https://github.com/saintego/nostr-shard-signer/issues/326)). Its panel offers Nostr Connect over `relay.ditto.pub` instead of `relay.nsec.app`. Its own sign-ups (Google, a generated key) are hidden; 0.7.0 linked to nstart.me there. If your page's Content Security Policy names the file, the new one is `https://cdn.jsdelivr.net/npm/window.nostr.js@0.8.1/dist/window.nostr.js`.

**Fixed:**

- `window.nostr.js`'s own button no longer shows next to the widget on Next.js pages, or others with an element with a shadow root first in `<body>` ([#331](https://github.com/saintego/nostr-shard-signer/issues/331)).

### 0.2.0: shared sign-in

**The hosted signer moved to its own origin, `https://signer.shardsigner.com` (#60).** It was `https://saintego.github.io/nostr-shard-signer`, which it shared with the portal, the examples and other sites. The bridge's default `bunkerOrigin` follows; load the bridge from `https://signer.shardsigner.com/nostr-bridge.js`. With your own `clientId`, add `https://signer.shardsigner.com` to the project's Web3Auth allowlist, or sign-in fails with `WEB3AUTH_INIT_FAILED`. Users' keys don't change (they depend on the `clientId`), but passkeys made for the old address don't carry over, and neither do Evolustr app keys set up there: the signer's Evolustr vault is now bound to a fixed name instead of the address (#154), and nothing is migrated from the old one (nobody used it there but tests). `https://saintego.github.io/nostr-shard-signer/nostr-bridge.js`, jsDelivr `@main` and the npm package already load the new bridge; a copy of an old bridge, or `bunkerOrigin` set to the old address, gets `SIGNER_MOVED` in the console.

**"Use my own signer" (#72):** a user who runs their own signer can choose it in the widget, under the sign-in panel; the bridge then frames it on that site instead of `bunkerOrigin`, without the site's `clientId` (see [Users with a signer of their own](#users-with-a-signer-of-their-own-use-my-own-signer)).

**Changed behaviour, for pages that pass no `clientId`:**

- `NostrBridge.init()` without a `clientId` now gets Google/Apple/X sign-in through the hosted signer's own Web3Auth project ([shared sign-in](#shared-sign-in-no-clientid)). Before, it meant extension and bunker sign-in only. For such a page this means:
  - it offers a sign-in whose keys the signer's operator can obtain;
  - its OAuth users get one npub shared with every other shared-mode site;
  - its users count on the shared project's bill, which donations cover for now; it may be limited, become paid or be turned off.
- **To keep Nostr-only sign-in, add `nostrOnly: true`** (or `data-nostr-only="true"` on the script tag). Pages that loaded the hosted bridge for extension and bunker users only should do this before shared sign-in goes live.
- The console says which sign-in a page got (`console.info` for shared sign-in).
- A page that is itself inside another site's frame can't use the signer anymore (`NESTED_FRAME`): that site could hide or cover the signer's prompts.
- Shared sign-in starts in the widget (Web3Auth's panel) and continues in a small window on the signer's origin only for the account's screens; `NostrBridge.login()` opens the sign-in sheet. The user's npub is derived from the login, not the login key itself, and each site keeps it on the device until the user signs out there.

**Added:**

- `appSettings` option, `data-app-settings` attribute and the `nostr-bridge:app-settings` window event ([#221](https://github.com/saintego/nostr-shard-signer/issues/221)): *More* in the widget that opens the page's own settings. `NostrBridge.openPanel()` leads back to the widget's panel.
- `permissions` option and `data-permissions` attribute ([#286](https://github.com/saintego/nostr-shard-signer/issues/286)): the permission groups the app needs (or NIP-46 permissions), asked together with the first group question. See [Permission groups](#permission-groups).
- Questions for other groups that arrive while one is open join it as one screen ([#285](https://github.com/saintego/nostr-shard-signer/issues/285)); a group that needs the popup moves the whole question there, and every declared group joins it ([#294](https://github.com/saintego/nostr-shard-signer/issues/294)).
- Text a site encrypts to the user (NIP-44 to their own key) is marked as that site's; reading it back there goes by Sync instead of asking each time ([#294](https://github.com/saintego/nostr-shard-signer/issues/294)).
- Settings show one Allow / Ask / Deny per group, each unpacked into its kinds on demand, Mixed when they differ; this replaces Advanced mode and the separate "Trust {site}" for lists. In a question about several groups, chats, Marmot and sync need an explicit choice on a site that isn't trusted, and an unticked group stays not set instead of denied ([#295](https://github.com/saintego/nostr-shard-signer/issues/295)).
- Private chats cover any message the other person sealed, deletions and edits included ([#293](https://github.com/saintego/nostr-shard-signer/issues/293)).
- A question about several groups shows Allow and Deny on every row; reading back the user's own copies of hide, mute and app data in a chat (43, 44, 78) goes by Private chats ([#297](https://github.com/saintego/nostr-shard-signer/issues/297)).
- Reading a Marmot device link (4459) the user's other devices sent them goes by Marmot instead of asking on each new site; other data the user encrypted to themselves still asks, and the question names the kind of event inside when there is one ([#299](https://github.com/saintego/nostr-shard-signer/issues/299)).
- On phones (narrower than 600px), the open widget takes the screen's height, Log out stays at its bottom edge while the Accounts tab scrolls, and the signer's windows have an outline so they stand out on a dark page ([#301](https://github.com/saintego/nostr-shard-signer/issues/301)).
- An identity's sites can be removed one at a time in the sign-in window, with what each was allowed and its history ([#303](https://github.com/saintego/nostr-shard-signer/issues/303)).
- Released versions of the bridge are hosted under `/v/<version>/` and never change, so a page can pin one with its hash ([#18](https://github.com/saintego/nostr-shard-signer/issues/18)). See [Pin a version](#pin-a-version-of-the-bridge).
- `nostrOnly` option and `data-nostr-only` attribute (npm types in 0.2.0).
- `locale` option and `data-locale` attribute: the widget's language, if the signer has it. The signer's text is bundled with it; pages can't change it.
- `theme` option and `data-theme` attribute (#168): the widget light or dark. `"auto"` (default) follows the system setting, `"light"` and `"dark"` are the page's choice; `NostrBridge.setTheme()` changes it later, for a page with its own dark-mode toggle. Only the widget's colours change (the frame keeps `color-scheme: normal`, so Chrome paints no backdrop behind it), and Web3Auth's panel follows. The signer's own windows (sign-in, prompts, its tab, `/restore`) follow the system setting. A page can't pass colours.
- `signInUi` option and `data-sign-in-ui` attribute: Web3Auth's own panel in the widget (`"panel"`, the default: every provider the project offers, wallets hidden, in Web3Auth's languages) or the signer's own Google, Apple, Facebook and X buttons in the sign-in window (`"buttons"`, in the signer's languages and design).
- `SIGNER_HELLO` carries `oauth: "own" | "shared" | "none"`.
- Prompts can't be clicked through by the host page: approve buttons react after a short delay, and, in Chromium, only while nothing covers them. In shared sign-in, sensitive requests (decrypts, profile, follow-list and relay-list replacements, deletions, Evolustr app keys, key export) are confirmed in a popup on the signer's origin. Self-hosters can turn that on for every page (`POPUP_CONFIRM=always`).
- The operator can block a single site from shared sign-in, with a list signed by the registry root key (`scripts/publish-blocklist.mjs`) or built into the signer. A blocked page gets the `SHARED_BLOCKED` warning and keeps extension and bunker sign-in.
- The decrypt prompt warns when a site asks for data the user encrypted to themselves, which can be the key to another app's private data, and otherwise shows whose message it is.
- `SIGNER_ERROR` code `SHARED_SIGN_IN_PAUSED`: the hosted signer paused new shared sign-ins because its shared project changed unexpectedly (#91). Signed-in users and extensions keep working.
- **Firefox:** the signer sends the page `{ type: "SIGNER_PING", nonce }` and starts only after `nostr-bridge.js` answers `SIGNER_PONG` (#67). Load the bridge from the signer's own origin; a copied or pinned old bridge gets `NOT_EMBEDDED` there.
- **Safari and every iPhone/iPad browser** keep the widget's stored data only until the browser quits. Users sign in again and get the same identities; the widget tells them once, and its button then says "Sign in again" (the bridge passes `returning=1` when the page remembers a sign-in through the signer). In these browsers only, the widget also tells the page which provider the user signed in with (Google, Apple, Facebook or X); the bridge keeps it in the page's `localStorage` (`nostr-bridge:provider`, cleared on log out) and the widget then offers "Continue with Google" with one tap, and "⋯" for the other ways. Your page can read that value, so a site can learn which provider a user signs in with in Safari and on iOS (#158). A site already in use signs in again from the relays' list copy, without waiting for Evolu.
- The account's list (names, which sites each identity is used on) also has an encrypted copy on the relays, without keys, and backups keep signed copies of the account's Nostr events, which `/restore` can publish again. The copy stays on relays and in their archives: whoever gets the account's root later (a stolen backup or master key) can read the account's site history in it, and its size and update times show roughly how many identities and sites an account has (#158).
- Self-hosting on Vercel with one click (`vercel.json`), the signer only.

**Fixed:**

- `NostrBridge.login()` called right after `init()` was lost when the signer wasn't listening yet; it now waits for it.
- A profile picture that can't be loaded shows the user's initial instead of a broken image, and users without a picture get their initial or a person icon instead of one from robohash.org ([#314](https://github.com/saintego/nostr-shard-signer/issues/314)).

**Changed for registrar API users:** `POST /register` now takes two steps like `/update` (a nonce, then a signed event), and answers 503 while Web3Auth's settings can't be read (#68). The portal does both steps for you.

---

<!-- #endregion changelog -->
## License

MIT — see [LICENSE](LICENSE).

<sub>Nostr login with Google, Apple and X · Nostr OAuth / social login · NIP-07 without a browser extension · `window.nostr` for any website · NIP-46 bunker login · MPC Nostr keys · Nostr onboarding for new users · #nostr #oauth #nip07 #nip46 #web3auth</sub>
