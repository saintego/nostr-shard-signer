// Text of KeyExportView (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const keyExportMessages = defineMessages('keyExport', {
  back: 'Back',
  title: 'Back up your key',
  intro: 'Keep this Nostr account yours, even without this app or the account you signed in with.',
  encrypted: 'Encrypted backup (recommended)',
  copyEncrypted: 'Copy encrypted backup',
  download: 'Download backup file',
  saveHint:
    'Save it with your passwords. To use it, import it with this password into a Nostr signer that supports encrypted keys (NIP-49).',
  password: 'Password',
  repeat: 'Repeat password',
  tooShort: 'Use at least {count} characters.',
  mismatch: "The passwords don't match.",
  encrypting: 'Encrypting…',
  create: 'Create encrypted backup',
  warning:
    'Your secret key grants **full control** of your Nostr identity. Never share it with anyone. Store it somewhere safe.',
  warningApp:
    "A backup doesn't take the key away from this app: **whoever runs it can still obtain it**, and Nostr keys can't be changed. For an identity nobody else can obtain, create a new key in a signer of your own.",
  warningShared:
    "A backup doesn't take the key away from the shared sign-in you used: **whoever runs it can still obtain it**, and Nostr keys can't be changed. For an identity nobody else can obtain, create a new key in a signer of your own.",
  npub: 'Public key (npub)',
  copyNpub: 'Copy npub',
  nsec: 'Secret key (nsec) — hidden after 10 s',
  hideNsec: 'Hide nsec',
  revealNsec: 'Reveal nsec',
  copyNsec: 'Copy nsec',
});
