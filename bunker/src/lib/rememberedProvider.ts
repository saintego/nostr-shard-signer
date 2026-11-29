// "Continue with Google" after Safari forgot the sign-in (#149). Safari and
// every iPhone/iPad browser clear the widget's storage when they quit, so a
// returning user would pick their provider in Web3Auth's panel again. The
// widget tells the page which provider they used, only in those browsers; the
// page's bridge keeps it and passes it back as `provider=`. The site can read
// it, which is the cost of the saved tap, so other browsers never send it.

import { PROVIDERS, type Provider } from './popupLogin';
import { forgetsUnusedSites } from './safariNotice';

/** A `provider=` value from the page: one of the signer's providers, or nothing. */
export function parseProvider(value: string | null): Provider | undefined {
  return PROVIDERS.find((p) => p === value);
}

/** The provider to hand to the page after a sign-in with `provider`: only in browsers that forget. */
export function providerToRemember(provider: string, userAgent: string): Provider | null {
  if (!forgetsUnusedSites(userAgent)) return null;
  return parseProvider(provider) ?? null;
}
