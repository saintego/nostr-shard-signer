// "Sign in again" and "Continue with Google" (#149) come from the page's
// bridge: `returning=` and `provider=` in the widget's address, then a
// RETURNING message once the frame has loaded (#277). Safari, and sometimes
// Chrome, reopens a restored tab's frame at the address it had before (the
// first visit, signed out), so the address alone can be stale. Only a label
// and a prewarm: the signer still checks everything itself.

import type { Provider } from './popupLogin';
import { parseProvider } from './rememberedProvider';

export interface Returning {
  readonly returning: boolean;
  readonly provider?: Provider;
}

/** The page's RETURNING message, validated; null for anything else. */
export function returningMessage(data: unknown): Returning | null {
  if (data === null || typeof data !== 'object') return null;
  const d = data as { type?: unknown; returning?: unknown; provider?: unknown };
  if (d.type !== 'RETURNING') return null;
  const provider = parseProvider(typeof d.provider === 'string' ? d.provider : null);
  return { returning: d.returning === true, ...(provider ? { provider } : {}) };
}
