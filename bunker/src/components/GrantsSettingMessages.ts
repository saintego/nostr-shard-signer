// Text of GrantsSetting (English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const grantsSettingMessages = defineMessages('grantsSetting', {
  title: 'What {site} may do',
  hint: 'Allow: no question. Ask: a question each time. Deny: refused without asking. Not set: asks the first time.',
  notSet: 'Not set',
  allowedByDefault: 'Allowed unless you change it',
  otherKinds: 'Other kinds of events you allowed',
  allow: 'Allow',
  ask: 'Ask',
  deny: 'Deny',
  own: 'Your account was made on {site}, so it asks less.',
  ownMarked: 'You treat {site} like your account’s own site, so it asks less.',
  makeOwn: 'Treat {site} like my account’s own site',
  makeOwnHint: 'You confirm it in the signer’s own window.',
  undoOwn: 'Stop treating it as my own site',
  allowInPrompt: 'Allowing happens when {site} asks, in the signer’s own window.',
  logins: 'Logins',
  chatSites: 'Sites that can read your private chats',
  noChatSites: 'No other site.',
  devices: 'Chat devices {site} added',
  devicesHint:
    'They stay in your encrypted groups after you turn Marmot off here. Remove them in a chat app on another of your devices; with no other device, they stay.',
  advanced: 'Advanced: ask for each kind of event, as before',
  advancedHint: 'Every request asks unless you tick “Don’t ask again” for its kind. On this site.',
  syncedHint: 'These choices follow your account to your other devices.',
  deviceHint: 'These choices are kept on this device.',
  ownQuestion: 'Treat {site} like your account’s own site?',
  ownSummary:
    '{site} can then post, sync, chat and keep lists without asking. Changing what other apps wrote still asks.',
});
