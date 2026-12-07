// Text of GrantsSetting (English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const grantsSettingMessages = defineMessages('grantsSetting', {
  title: 'What {site} may do',
  hint: 'Allow: no question. Ask: a question each time. Deny: refused without asking. Not set: no choice yet.',
  notSet: 'Not set: asks the first time.',
  notSetLearning: 'Not set: allowed when {site} uses it this week, as a trusted site.',
  siteOnly:
    'Everything is allowed: you signed in with {site}’s own account, which holds your key anyway.',
  mixed: 'Mixed',
  mixedHint: 'Not the same for all: {list}.',
  byKind: 'differs by kind',
  unset: 'not set',
  eachKind: 'Each kind',
  unpackAll: 'Show each kind for every group',
  othersData: 'Change what other apps wrote',
  alwaysAsks: 'Always asks.',
  declaredUnused: '{site} asked for this when you signed in. Not used yet.',
  unusedHint: 'An Allow not used for 3 months goes back to Not set.',
  otherKinds: 'Other kinds of events you allowed',
  allow: 'Allow',
  ask: 'Ask',
  deny: 'Deny',
  own: 'Your account was made on {site}, so it’s a trusted site.',
  ownMarked: 'You trust {site}.',
  makeOwn: 'Trust {site}',
  makeOwnHint: 'You confirm it in the signer’s own window.',
  undoOwn: 'Stop trusting it',
  trustedDetails: 'What a trusted site may do',
  trustedLearns:
    'In its first week, it may post, sync, chat and keep lists without asking: each group it uses is set to Allow.',
  trustedPopupGroups:
    'Private chats, Marmot and sync can be allowed on this page. On other sites only when the site asks, in the signer’s own window.',
  trustedRelays: 'Its first list of relays is saved without asking.',
  trustedOthers:
    'Once another site uses your account, the chats and Marmot it was allowed this way ask you once again.',
  trustedStillAsks: 'Changing or deleting what other apps wrote still asks.',
  trustedMadeHere: 'The site where your account was made is trusted without asking you.',
  allowInPrompt: 'Allowing happens when {site} asks, in the signer’s own window.',
  logins: 'Logins',
  chatSites: 'Sites that can read your private chats',
  noChatSites: 'No other site.',
  devices: 'Chat devices {site} added',
  devicesHint:
    'They stay in your encrypted groups after you turn Marmot off here. Remove them in a chat app on another of your devices; with no other device, they stay.',
  syncedHint: 'These choices follow your account to your other devices.',
  deviceHint: 'These choices are kept on this device.',
  ownQuestion: 'Trust {site}?',
  ownSummary:
    '{site} can then post, sync, chat and keep lists without asking. Changing what other apps wrote still asks.',
});
