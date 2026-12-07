// Text for permission groups (#272), English defaults (i18n.ts). {site} is the
// asking site's host, {host} a relay's or service's host, {sites} a list of
// hosts. Written for people who don't know Nostr: what will happen, who sees it.
import { defineMessages } from './i18n';

export const groupMessages = defineMessages('groups', {
  // Group names, as Settings lists them.
  posting: 'Posting',
  lists: 'Lists and app data',
  chats: 'Private chats (NIP-17)',
  marmot: 'Encrypted group chats (Marmot)',
  sync: 'Syncing its data',
  profile: 'Profile and contacts',
  uploads: 'Uploads',
  relayLogin: 'Log in to {host}',
  webLogin: 'Log in to {host}',
  create: 'Add new',
  replace: 'Change or delete',

  // A group's parts, as Settings shows them unpacked (#295).
  'part:posting:1': 'Notes and replies',
  'part:posting:6': 'Reposts',
  'part:posting:7': 'Reactions',
  'part:posting:1111': 'Comments',
  'part:posting:30023': 'Articles',
  'part:posting:30818': 'Wiki pages',
  'part:posting:31922': 'Calendar events',
  'part:posting:5': 'Delete what it posted',
  'part:lists:bookmarks': 'Bookmarks',
  'part:lists:appdata': 'Its app data',
  'part:lists:other': 'Other lists',
  'part:chats:send': 'Send messages',
  'part:chats:read': 'Read messages',
  'part:chats:10050': 'Set up where messages reach you',
  'part:marmot:450': 'Add this device to your groups',
  'part:marmot:keys': 'Keys for invitations',
  'part:marmot:10051': 'Set up where invitations reach you',
  'part:sync:write': 'Save its encrypted data',
  'part:sync:read': 'Read its encrypted data',
  'part:profile:0': 'Profile',
  'part:profile:3': 'Follows',
  'part:profile:10002': 'Set up your relays',
  'part:uploads:upload': 'Upload files',
  'part:uploads:delete': 'Delete files',

  // The question for a group: title and what it means.
  'posting:create': 'Let {site} post as you?',
  'posting:createSummary':
    'Notes, replies, reactions and articles appear publicly under your name.',
  'posting:replace': 'Let {site} change or delete what it posted?',
  'posting:replaceSummary': 'Only posts this site published. Deleting anything else still asks.',
  'lists:create': 'Let {site} make lists and keep its data?',
  'lists:createSummary': 'New lists, entries added to your lists, and this site’s own settings.',
  'lists:replace': 'Let {site} change or remove what it added?',
  'lists:replaceSummary':
    'Only entries and data this site added. What other apps added still asks.',
  'chats:create':
    'Let {site} read all your private chats, also those from other sites, and send messages as you to anyone?',
  'chats:createSummary': '{site} sees the messages people sent you and the ones you sent.',
  'chats:replace': 'Let {site} change where your private messages go?',
  'chats:replaceSummary': 'Messages sent to you would go to the relays it chooses.',
  'marmot:create': 'Let {site} join your encrypted groups as you, until you remove that device?',
  'marmot:createSummary':
    '{site} adds a device to your encrypted group chats. Members then send it their messages, also after you turn this off, until the device is removed.',
  'marmot:replace': 'Let {site} change where your group invitations go?',
  'marmot:replaceSummary': 'Invitations to group chats would go to the relays it chooses.',
  'sync:create': 'Let {site} sync its data? It keeps an encrypted copy on your relays.',
  'sync:createSummary':
    '{site} gets a key for its own encrypted data, on your other devices too. Other apps’ data stays locked.',
  'sync:replace': 'Let {site} change how its data is locked?',
  'sync:replaceSummary': 'A wrong change can lock you out of this site’s synced data.',
  'profile:create': 'Let {site} set up your profile?',
  'profile:createSummary':
    'Your first profile, follow list or relay list. Replacing them later asks again.',
  'profile:replace': 'Let {site} change your profile and follows?',
  'profile:replaceSummary': 'Only versions this site wrote. What other apps wrote still asks.',
  'uploads:create': 'Let {site} upload files as you?',
  'uploads:createSummary': 'It can upload and list files on media servers in your name.',
  'uploads:replace': 'Let {site} delete files you uploaded?',
  'uploads:replaceSummary': 'Deleted files can’t be brought back.',
  'relayLogin:create': 'Let {site} log in to {host} as you?',
  'relayLogin:createSummary':
    'The relay learns it’s you and may show {site} what only you can see there.',
  'webLogin:create': 'Let {site} log in to {host} as you?',
  'webLogin:createSummary': 'The service learns it’s you and lets {site} act as you there.',

  // Asked again on the account's own site.
  reconfirmChats:
    'This account is now also used on {sites}. Keep letting {site} read all your private chats?',
  reconfirmMarmot:
    'This account is now also used on {sites}. Keep letting {site} join your encrypted groups as you?',
  alsoReading: '{sites} can also read these chats.',
  anotherSite: 'another site',

  // Answers.
  allow: 'Allow',
  ask: 'Ask each time',
  deny: 'Deny',
  stop: 'Stop asking this site',
  allowAll: 'Allow all: {group}',
  askHint:
    '“Ask each time” lets this request through and asks again for each next one. Sites can ask often, for example for every message, so this can mean many questions.',
  changeLater: 'You can change this in Settings.',

  // Why a request asks on its own (#272 section 4).
  redirect: 'This changes where your posts, private messages or invitations go.',
  'not-last-writer': 'Another app wrote the current version. Approving replaces it.',
  'list-removal': 'This removes entries another app added.',
  'not-own-delete': 'This deletes something {site} didn’t publish.',
  'unknown-current':
    'The signer couldn’t check what’s there now, so it can’t tell what this replaces.',
  'used-elsewhere': 'Your key is also used outside this sign-in, so changes always ask.',
  'sensitive-list': 'Mute and block lists always ask.',
  expiration: 'This data would delete itself later.',
  'private-unreadable':
    'Some private entries can’t be read, so the signer can’t tell what changes.',
});

export type GroupMessages = typeof groupMessages.en;
