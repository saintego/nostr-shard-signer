// Text of ReviewInPopupView (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const reviewInPopupMessages = defineMessages('reviewInPopup', {
  asks: '{site} sent a request',
  review: 'Review this request',
  explain: 'It opens in a separate window, where you can approve or reject it.',
  reject: 'Reject',
  waitingOne: '1 more request waiting',
  waitingMany: '{count} more requests waiting',
});
