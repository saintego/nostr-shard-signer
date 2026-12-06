// Text of ActivityTab (English defaults, lib/i18n.ts). {site} is a site's host.
import { defineMessages } from '../lib/i18n';

export const activityMessages = defineMessages('activity', {
  tab: 'Activity',
  title: 'What was signed in your name on {site}',
  empty: 'Nothing yet.',
  silent: 'without a question',
  created: 'first at this address',
  decrypted: 'Read private data',
  encrypted: 'Encrypted a message',
  other: 'Other sites',
  otherLine: '{count} requests, last {when}',
  kept: 'Kept for the last {count} requests per site.',
});
