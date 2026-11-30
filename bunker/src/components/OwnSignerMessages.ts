// Text of "Use my own signer" (#72; OwnSignerView and the link under the
// sign-in panel; English defaults, lib/i18n.ts). {site} is the site's host.
import { defineMessages } from '../lib/i18n';

export const ownSignerMessages = defineMessages('ownSigner', {
  link: 'Use my own signer',
  backLink: 'Use this site’s signer',
  title: 'Use your own signer',
  explain:
    'If you run your own copy of this signer, enter its address. {site} will then use it for you, with your own sign-in setup. {site} can’t see your keys.',
  label: 'Your signer’s address',
  placeholder: 'https://signer.example.com',
  reload: 'The page reloads once. To come back, choose “Use this site’s signer” in your signer.',
  use: 'Use it',
  cancel: 'Cancel',
  invalid: 'That isn’t a web address.',
  notHttps: 'Your signer needs an https:// address.',
  same: 'That’s this signer.',
});
