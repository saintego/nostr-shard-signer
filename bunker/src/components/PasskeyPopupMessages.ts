// Text of PasskeyPopupView (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const passkeyPopupMessages = defineMessages('passkeyPopup', {
  openFromSigner: 'Open this window from the signer to use your passkey.',
  waiting: 'Waiting for the signer…',
  createTitle: 'Create a passkey',
  useTitle: 'Use your passkey',
  createExplain:
    'Your device will ask you to create a passkey for this signer. It protects the keys of your app data.',
  useExplain: 'Your device will ask for your passkey to unlock the keys of your app data.',
  cancel: 'Cancel',
  continue: 'Continue',
});
