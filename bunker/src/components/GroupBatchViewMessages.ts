// Text of GroupBatchView (English defaults, lib/i18n.ts): several groups'
// questions on one screen (#285). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const groupBatchMessages = defineMessages('groupBatch', {
  title: '{site} asks for:',
  allowSelected: 'Allow selected',
  denyAll: 'Deny all',
  askAll: 'Ask each time for all of these',
  hint: 'Unticked ones are denied. You can change each one later in Settings.',
});
