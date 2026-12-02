# Back up and restore

Your account comes back whenever you sign in again with the same Google, Apple, Facebook or X account. A backup is for everything else: if that account is lost, or if the sign-in service stops.

## Making a backup

In the signer's panel (the round picture in the app's corner), choose **Back up your account**. A window of the signer opens with two things:

- **Your master key.** Every identity of your account can be rebuilt from it. Save it with a password (recommended) in a password manager, or write it down. Anyone who has it can use all your identities.
- **A backup file.** It holds your identities' names, which sites use them, the keys of accounts you brought over or imported, and signed copies of your account's Nostr data. It is encrypted: it opens only with your master key, or with an extension or bunker that holds it.

Back up again after you bring over or import an account, or add identities. A backup made before doesn't have them.

## Restoring

Open **https://signer.shardsigner.com/restore/** yourself: type it in or use a bookmark, never a link from a message or a site. There you can:

- **Open your account** with the master key, or open the backup file.
- **Export each identity's key** into Amber, an extension or a bunker. See [Move your keys to another signer](./move-keys.html).
- **Put the backup back into your account.** If your account's list was lost (the service that keeps it may be reset), the page offers to put back the identities and sites your backup has, brought-over accounts included, with their keys.
- **Publish your data again.** Your profile, follows, relay list and app keys go back to the relays, if a relay lost them. Anything newer on the relays is never replaced.
