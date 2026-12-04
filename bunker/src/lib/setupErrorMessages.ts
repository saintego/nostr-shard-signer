// Text of the error card when sign-in can't be set up or fails.
import { defineMessages } from './i18n';

export const setupErrorMessages = defineMessages('setupErrors', {
  notEmbedded: 'Unauthorized context',
  notEmbeddedDetail: 'This signer must be embedded in an authorized page.',
  nested: 'Unsupported embedding',
  nestedDetail: 'The page using this signer must not be inside another frame.',
  protocol: 'Version mismatch',
  noMethod: 'No sign-in method',
  noMethodDetail: 'No clientId was given and no Nostr signer is available on the page.',
  denied: 'Access denied',
  web3auth: 'Web3Auth init failed',
  init: 'Initialization error',
  protocolDetail: 'nostr-bridge.js speaks protocol {protocol}; this signer supports {supported}.',
  deniedDetail: '"{origin}" is not authorized for this clientId.',
  unknownClient: 'Unknown clientId',
  unknownClientDetail: 'Web3Auth has no project with this clientId.',
  misconfigured: 'Signer misconfiguration',
  misconfiguredDetail:
    'Missing root registry public key. Build the signer with VITE_ROOT_PUBKEY_HEX.',
  loginFailed: 'Login failed',
  popupBlocked: 'Popup blocked',
  popupBlockedDetail: 'Allow popups for this signer and try again.',
  paused: 'Sign-in paused',
  pausedDetail:
    'The shared sign-in changed in a way this signer didn’t expect, so new sign-ins are paused to keep your keys safe. Sites you’re already signed in to keep working.',
});
