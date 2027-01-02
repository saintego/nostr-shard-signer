// Text of ExtensionNotice (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const extensionNoticeMessages = defineMessages('extensionNotice', {
  title: "Your browser extension isn't answering",
  explain:
    '{site} signs with your browser extension (e.g. Alby). Open or unlock the extension and answer there.',
  another:
    'Or sign in another way, for example with a signer app like Amber. The page reloads, and the extension is left out on this site until you log out.',
  signInAnotherWay: 'Sign in another way',
  wait: 'Keep waiting',
});
