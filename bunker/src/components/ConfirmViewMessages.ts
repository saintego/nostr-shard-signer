// Text of ConfirmView (English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const confirmViewMessages = defineMessages('confirmView', {
  asks: '{site} asks:',
  asksPrefix: 'Asking:',
  details: 'Show details',
  reject: 'Reject',
  approve: 'Approve',
  waitingOne: '1 more request waiting',
  waitingMany: '{count} more requests waiting',
  chatTitle: 'Let {site} read and send your private chats?',
  chatSummary:
    '{site} sees the messages people sent you and the ones you sent, and can send messages as you.',
  kindRemember: 'Don’t ask again on this site: {what}',
  chatRemember: 'Don’t ask again for private chats on this site',
});
