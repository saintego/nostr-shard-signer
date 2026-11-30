// Text of GlobalSignInPopupView (English defaults, lib/i18n.ts). {site} is the
// site's host, as the widget verified it.
import { defineMessages } from '../lib/i18n';

export const globalSignInMessages = defineMessages('globalSignIn', {
  title: 'Sign in to your Nostr account',
  forSite: 'For {site}',
  explain:
    'Your account works on every site that uses this sign-in. Whoever runs this sign-in service can access it; {site} can’t.',
  signIn: 'Sign in',
  google: 'Continue with Google',
  apple: 'Continue with Apple',
  facebook: 'Continue with Facebook',
  x: 'Continue with X',
  providerHint: 'Use the one you used before. You can link the others to your account later.',
  waiting: 'Connecting to the site…',
  working: 'Signing in…',
  done: 'Done. You can go back to {site}.',
  broughtOver:
    'Your account from {site} is now in your global account. To use it on another site, sign in there, open “Add or manage identities” and pair it.',
  close: 'Close',
  retry: 'Try again',
  back: 'Back',
  openerChanged:
    'The page that asked for this sign-in changed while you were signing in, so nothing was sent to it. Close this window and try again from the site.',
  paused:
    'The shared sign-in changed in a way this signer didn’t expect, so new sign-ins are paused to keep your keys safe. Sites you’re already signed in to keep working.',
  // What the window is doing (#110)
  phaseLogin: 'Waiting for the sign-in…',
  phaseChecking: 'Checking your account…',
  phaseSaving: 'Saving…',
  slowHint: 'This is taking longer than usual: a relay or your connection is slow.',
  timedOut: 'This took too long ({phase}). Check your connection and try again.',
  failed: 'Sign-in failed: {reason}',
  refused: 'This window can only be opened from the sign-in widget on a site.',
  notSetUp: 'This sign-in isn’t available yet.',
});
