// Text of ChatAccessSetting (English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const chatAccessMessages = defineMessages('chatAccess', {
  title: 'Private chats',
  ask: '{site} asks before it reads or sends a private message. To stop that, tick “Don’t ask again” the next time it asks.',
  allowed:
    '{site} can read and send your private chats without asking. Other private data, like your apps’ keys, still asks.',
  revoke: 'Ask again',
});
