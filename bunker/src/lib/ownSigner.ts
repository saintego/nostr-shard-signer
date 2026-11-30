// "Use my own signer" (#72, part 1): a user who runs their own copy of this
// signer, with their own Web3Auth project, has sites use it instead of the
// site's signer. The widget asks for the address and hands it to the page's
// bridge, which keeps it for that site and frames that signer from then on.
//
// Safe for the user by design: a page or signer that sends them to a fake
// address gets no key, because Web3Auth starts only on the origins in the
// user's own project's allowlist. The address is only a URL: the bridge checks
// it again before using it.

import type { Result } from './masterKey';

/** Set by the bridge in the frame's URL when this signer is the user's own choice on the site. */
export const OWN_SIGNER_PARAM = 'ownSigner';

/** The longest address accepted: a hostname and a short path. */
const MAX_LENGTH = 200;

/** Hosts that may use plain http: a signer on the user's own machine, for trying it. */
const isLocal = (host: string) =>
  host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.localhost');

/**
 * The signer address the user typed, as the bridge stores it: origin plus an
 * optional path, without a trailing slash, query or fragment. "signer.me"
 * becomes "https://signer.me". `current` is the signer showing the form: the
 * same address is refused (nothing would change).
 */
export function parseSignerAddress(input: string, current: string): Result<string> {
  const text = input.trim();
  if (!text || text.length > MAX_LENGTH) return { ok: false, error: 'invalid' };
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    return { ok: false, error: 'invalid' };
  }
  if (url.username || url.password) return { ok: false, error: 'invalid' };
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal(url.hostname)))
    return { ok: false, error: 'not-https' };
  if (!url.hostname.includes('.') && !isLocal(url.hostname)) return { ok: false, error: 'invalid' };
  const path = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '');
  const address = url.origin + path;
  if (address === normalize(current)) return { ok: false, error: 'same' };
  return { ok: true, value: address };
}

const normalize = (base: string) => {
  try {
    const url = new URL(base);
    return url.origin + (url.pathname === '/' ? '' : url.pathname.replace(/\/[^/]*$/, ''));
  } catch {
    return base;
  }
};

/** This signer's own address, as the bridge names it (`bunkerOrigin`): the folder signer.html is in. */
export const signerAddress = (href: string) => normalize(href);
