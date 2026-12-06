// Text of the /restore page (RestoreView, RestoreIdentities; English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const restoreMessages = defineMessages('restore', {
  title: 'Restore your Nostr account',
  intro:
    'Bring back the identities of your account from its master key or backup file, and move their keys into another signer (Amber, an extension or a bunker).',
  checkAddress: 'Only use this page at an address you typed in yourself or saved as a bookmark.',
  framed:
    'This page only works in its own tab, opened by you. Close this and type the address yourself.',
  opened:
    'This page was opened by another page. For your safety, close it and type the address yourself.',
  publishTitle: 'Publish your account’s data again',
  publishExplain:
    'This backup holds signed copies of your account’s Nostr events: app keys, the signer’s own records, and each identity’s profile, follows and relay list. Every relay is checked first: anything with a newer version there is skipped.',
  publishChecking: 'Checking the relays…',
  publishKind_profile: 'Profile',
  publishKind_follows: 'Follow list',
  publishKind_relays: 'Relay list',
  publishKind_vault: 'App data keys (Evolustr)',
  publishKind_counter: 'Identity counter',
  publishKind_list: 'Copy of the account’s list',
  publishKind_pointer: 'Linked sign-in',
  publishSaved: 'saved {date}',
  publishNewer: 'a newer one is on the relays: skipped',
  publishUnknown: 'couldn’t check the relays: not sent',
  publishOldNote:
    'Sent only if you tick it: an old profile, follow list or relay list would replace what you changed since on relays that don’t have the newer one.',
  publishOldLinks:
    'This backup is {days} days old. A linked sign-in you removed after it would come back if you send it.',
  publishButton: 'Publish the ticked ones',
  publishing: 'Sending…',
  published: 'Sent: {ok} of {count} events reached at least one relay.',
  keyTitle: 'With your master key',
  keyField: 'Master key (nsec1… or ncryptsec1…)',
  password: 'Its password',
  open: 'Open',
  fileTitle: 'With a backup file',
  fileField: 'Backup file',
  fileFor: 'This file belongs to the account {npub}.',
  unlockKey: 'Open it with the master key above',
  unlockExtension: 'Open it with the Nostr extension in this browser',
  bunkerField: 'Or a bunker:// address (Amber…)',
  unlockBunker: 'Open it with this bunker',
  working: 'Opening…',
  removeFromSigner:
    'Done with the master key? Remove it from your extension or Amber now: it isn’t an account, and every identity can be derived from it.',
  putBackTitle: 'Put this backup back into your account',
  putBackMissing:
    'Your account’s list is missing {identities} identities and {sites} site pairings that this backup has. The service that keeps the list may have been reset. Identities you brought over or imported come back with their keys.',
  putBackMarked:
    '{n} of your identities were used outside this signer (exported or opened elsewhere), and your account no longer shows it. Putting the backup back marks them again, so sites ask before changing data that belongs to them.',
  putBackButton: 'Put them back into my account',
  putBackWorking: 'Saving to your account…',
  putBackDone: 'Done: your account has them again. Sign in on a site to use them.',
  putBackUnsynced:
    'Saved, but the sync service hasn’t confirmed it yet. Open this backup here again later: if they’re still missing, put them back again.',
  identitiesTitle: 'Your identities',
  unnamed: 'Identity {n}',
  usedOn: 'Used on {sites}',
  exportKey: 'Export this identity’s key',
  exportPassword: 'Password for the exported key (recommended)',
  show: 'Show the key',
  showPlain: 'Show it without a password',
  copy: 'Copy',
  copied: 'Copied',
  exportHint:
    'Paste it into Amber, your extension or your bunker. This identity is then marked “used elsewhere”: sites ask before changing its data.',
  evolustrWarning:
    'Apps that keep strict app data with Evolustr need their own recovery phrase in another signer: the key alone doesn’t open that data.',
  startOver: 'Start over',
});
