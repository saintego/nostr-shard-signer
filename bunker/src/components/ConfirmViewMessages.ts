// Text of ConfirmView (English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const confirmViewMessages = defineMessages('confirmView', {
  asks: '{site} asks:',
  details: 'Show details',
  reject: 'Reject',
  approve: 'Approve',
  waitingOne: '1 more request waiting',
  waitingMany: '{count} more requests waiting',
  chatTitle: 'Let {site} read your private chats?',
  chatSummary: '{site} will see the messages people sent you and the ones you sent.',
  chatRemember: 'Don’t ask again for private chats on this site',
});
