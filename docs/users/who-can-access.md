# Who can access your keys

Short answer: **the site's page can't. Whoever runs the sign-in service can.** Here's who that is, and how to change it.

## The site you use

The site's page never gets your key, and a bug on that page can't read it either. The key is only in the signer, on another address that the browser keeps apart. The page receives your public key and what you sign.

## Whoever runs the sign-in

Google, Apple or X don't hold your Nostr key. A service called Web3Auth splits it into shares across its network, and it's put back together only in your browser, inside the signer. But whoever controls the Web3Auth project behind the button can get it back:

- **Shared sign-in** (most sites): the people who run this signer. In practice that's anyone who can change the signer's code: the maintainers, the hosting, and the software it's built from.
- **A site with its own sign-in project:** that site's owner, for the identities you created there.

That's why this suits everyday social apps more than high-value keys.

## Making the key yours alone

- **Move your keys to a signer you control.** Export them into Amber, an extension or a bunker, then sign in with that. See [Move your keys to another signer](./move-keys.html).
- **Already using an extension or bunker?** Then the signer never holds your key at all.
- **App data keys** (apps that encrypt your data with Evolustr) can be protected by a passkey on your device instead of your sign-in.

## It's early software

The signer is new and hasn't had a security review yet. Don't use it for a key that protects money or anything you can't afford to lose.

## What can be lost

Your list of identities (their names, which sites use which one, and identities you brought over or imported) is kept on a free sync service, Evolu, that may be reset. Identities made from your sign-in come back after a reset. Brought-over and imported ones come back only from a [backup file](./backup.html), so use "Back up now" when the widget offers it.

## If the sign-in service stops

If the Web3Auth project were closed, you couldn't get your key back through Google, Apple or X any more. Keys you [backed up](./backup.html) or moved to another signer keep working.
