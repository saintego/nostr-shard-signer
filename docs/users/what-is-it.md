# What this is

Some Nostr apps let you sign in with Google, Apple, Facebook or X. Behind that button is the **Shard Signer**: a small window in the corner of the app that keeps your Nostr account for you.

- **You get a real Nostr account.** Your npub, profile, follows and posts work in every Nostr app, not only this one.
- **The app never sees your key.** The signer runs on its own address (`signer.shardsigner.com`), which the browser keeps apart from the app's page. The app only gets your public key and the posts you sign.
- **Nothing to install.** Sign in with an account you already have. The key is made from that sign-in, so the same sign-in gives you the same account again, on another device too.
- **Several identities.** One account can hold several Nostr identities, for example one for work and one for friends. You choose which one each site uses.
- **Already on Nostr?** The same Sign in button offers your browser extension (Alby, nos2x…) or a bunker such as Amber. Then the signer never holds your key at all, and you add or switch accounts there: do that first, then log out here and sign in again.

## What the signer asks you

The signer asks by what a site wants to do, not request by request: post as you, keep lists, read your private chats, join your encrypted group chats, sync its data, change your profile, upload files, or log in somewhere as you. The first time a site wants one of these, you choose: Allow, Ask each time, or Deny. "Ask each time" really asks every time, for example for every message in a chat; and "Allow all" there switches that group to Allow. Posting is allowed everywhere unless you change it, and the site where you made your account doesn't ask for what it does itself. Some things always ask: when a site would change or delete what another app wrote, change where your posts or messages go, or read private data that belongs to another app. The questions about private chats and group chats open in a small window of the signer's own, which the site can't cover or change. Your avatar shows when something was signed without a question; click it to see the list (Activity), and change your choices in Settings.

Next: [who can access your keys](./who-can-access.html), and how to [back up your account](./backup.html).
