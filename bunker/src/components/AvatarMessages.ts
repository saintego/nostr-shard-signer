// Text of AvatarView (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const avatarMessages = defineMessages('avatar', {
  open: 'Open Nostr profile',
  openNotBackedUp: 'Open Nostr profile (key not backed up)',
  alt: 'Profile avatar',
  approved: 'Open Nostr profile (new in Activity: allowed without a question)',
});
