# Move your keys to another signer

You can take any identity out of the Shard Signer and use it with a signer you control. Your npub, followers and posts stay the same.

1. **Get the key.**
   - In the signer's panel: **Keys** → **Export key**. A window of the signer opens and shows the key.
   - Or at **https://signer.shardsigner.com/restore/**, with your master key or backup file: **Export this identity's key**.

   Choose a password for it if you can (an `ncryptsec…` key). A plain `nsec…` key works too, but anyone who sees it can use your identity.
2. **Put it into your signer:** Amber on Android, a browser extension (Alby, nos2x…) or a bunker (nsecBunker…).
3. **Sign in with that signer** next time: the Sign in button offers your extension or bunker. If an extension doesn't answer, the button says so and lets you sign in another way, for example with Amber.

After an export, the signer marks that identity as **used elsewhere**: sites then ask you before changing its data, since another app might change it too.

Apps that keep encrypted data with Evolustr need their own recovery phrase in the new signer: the key alone doesn't open that data.
