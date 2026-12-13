// Text of ProfileModal (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const profileModalMessages = defineMessages('profileModal', {
  openInTab: 'Open in a new tab',
  tabAccount: 'Account',
  tabProfile: 'Profile',
  tabKeys: 'Keys',
  tabSettings: 'Settings',
  loadingProfile: 'Loading your profile from the relays…',
  keyInWindow:
    'To see or copy your secret key, use Export key: it opens in the signer’s own window, where this site can’t see or cover it.',
  viaExtension:
    'Signed in through your extension or bunker. It tells this signer which account you use; the signer never holds that key.',
  openInTabHint: 'Want to see where your account lives? Open the signer in its own tab.',
  title: 'My Nostr Identity',
  close: 'Close',
  backupAsk: 'Back up your Nostr key, so you never lose this account.',
  backupNow: 'Back up now',
  later: 'Later',
  npub: 'Public key (npub)',
  copyNpub: 'Copy npub',
  nsec: 'Secret key (nsec)',
  copyNsec: 'Copy nsec',
  hide: 'Hide',
  reveal: 'Reveal',
  displayName: 'Display name',
  avatarUrl: 'Avatar URL',
  about: 'About',
  aboutExample: 'A short bio',
  lightning: 'Lightning address',
  signedElsewhere: 'Signing is handled by your connected extension or bunker.',
  logOut: 'Log out',
  logOutThis: 'Log out of this account',
  logOutThisHint: 'Signs out of this account on this site. Your other accounts stay signed in.',
  saved: 'Saved ✓',
  saveFailed: 'Error: {reason}',
  saving: 'Saving…',
  save: 'Save to relays',
  keyWarningApp:
    "Your secret key grants **full control** of your Nostr identity. Copying it doesn't take it away from this app: whoever runs it can still obtain it.",
  keyWarningShared:
    "Your secret key grants **full control** of your Nostr identity. Copying it doesn't take it away from the shared sign-in you used: whoever runs it can still obtain it.",
  sharedKey:
    'You signed in through the shared sign-in of Nostr Shard Signer, so this key is the same on every site that uses it. It is free while donations cover its costs and may be limited or turned off, so keep a backup.',
  support: 'Support it',
  exportKey: 'Export key',
  approveTitle: 'Approve without asking',
  approveHint:
    '{site} can sign these as you without a confirmation prompt. Uncheck any you want to approve one by one. Profile, follow and relay list changes, deletions, changes to your app data keys and reading other private data always ask.',
  relaysTitle: 'Publish relays',
  relaysHint: 'Used when saving your profile.',
  removeRelay: 'Remove {relay}',
  add: 'Add',
});
