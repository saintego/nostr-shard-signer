// Text of LoginView (English defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const loginViewMessages = defineMessages('loginView', {
  signIn: 'Sign in',
  signInAgain: 'Sign in again',
  signedOutHint:
    'You were signed out here (your browser may have cleared it). Your account is safe.',
  signUp: 'Sign up',
  // A remembered provider (#149): its button, and the usual sign-in next to it
  continueWith: 'Continue with {provider}',
  other: '⋯',
  otherWays: 'Other ways to sign in',
});
