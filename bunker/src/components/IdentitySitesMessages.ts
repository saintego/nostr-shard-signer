// Text of IdentitySites (English defaults, lib/i18n.ts). {name} is the
// identity's name, {site} a site's host.
import { defineMessages } from '../lib/i18n';

export const identitySitesMessages = defineMessages('identitySites', {
  open: 'Sites',
  title: 'Sites using {name}',
  explain:
    'Remove a site you no longer use, such as a preview that’s gone. It can’t sign as {name} any more, and what you allowed it and its history here are deleted. If you use {name} there again, it starts like a new site.',
  none: 'No site uses {name}.',
  here: 'This site',
  created: 'Created it',
  remove: 'Remove',
  confirm: 'Remove {site} from {name}? What you allowed it and its history go too.',
  cancel: 'Cancel',
  back: 'Back',
});
