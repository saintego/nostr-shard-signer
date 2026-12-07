// A site's own encrypted data (#294): what a site encrypts to the user carries a
// mark in its NIP-44 nonce, so reading it back on the same site goes by Sync
// instead of asking as another app's private data (#63). No state: WebCrypto only.
//
// The nonce is 16 random bytes and the first 16 bytes of an HMAC of the site's
// origin and those bytes, keyed by a key derived from the user's secret key.
// The ciphertext stays standard NIP-44: any signer decrypts it. Only the key's
// holder can make or check the mark, and only for the origin that asked: a site
// that copies another site's ciphertext gets the question with its warning.

const RANDOM = 16;
const TAG = 16;
const encoder = new TextEncoder();
const LABEL = encoder.encode('nostr-shard-signer site data v1');

const hmacKey = (raw: Uint8Array) =>
  crypto.subtle.importKey('raw', raw as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
const hmac = async (key: Uint8Array, message: Uint8Array) =>
  new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(key), message as BufferSource));

async function tagOf(secretKey: Uint8Array, origin: string, random: Uint8Array) {
  const origin8 = encoder.encode(origin);
  const message = new Uint8Array(origin8.length + 1 + random.length);
  message.set(origin8);
  message.set(random, origin8.length + 1); // a zero byte between: no origin is a prefix of another
  return (await hmac(await hmac(secretKey, LABEL), message)).subarray(0, TAG);
}

/** A NIP-44 nonce marking the text as `origin`'s own. */
export async function siteNonce(secretKey: Uint8Array, origin: string): Promise<Uint8Array> {
  const random = crypto.getRandomValues(new Uint8Array(RANDOM));
  const nonce = new Uint8Array(RANDOM + TAG);
  nonce.set(random);
  nonce.set(await tagOf(secretKey, origin, random), RANDOM);
  return nonce;
}

const decodeBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** Whether a NIP-44 v2 payload's nonce marks it as `origin`'s own. */
export async function isSiteData(
  payload: string,
  secretKey: Uint8Array,
  origin: string
): Promise<boolean> {
  try {
    const data = decodeBase64(payload);
    if (data[0] !== 2 || data.length < 1 + RANDOM + TAG) return false;
    const random = data.subarray(1, 1 + RANDOM);
    const tag = data.subarray(1 + RANDOM, 1 + RANDOM + TAG);
    const want = await tagOf(secretKey, origin, random);
    let diff = 0;
    for (let i = 0; i < TAG; i++) diff |= (want[i] ?? 0) ^ (tag[i] ?? 0);
    return diff === 0;
  } catch {
    return false; // not base64, or not NIP-44
  }
}

/**
 * The request decrypts text the user encrypted to themself on this site: the
 * peer is the user's own key and the nonce carries this site's mark.
 */
export async function isSiteDataDecrypt(
  method: string,
  params: readonly string[],
  secretKey: Uint8Array,
  pubkey: string,
  origin: string
): Promise<boolean> {
  const [peer, ciphertext] = params;
  if (method !== 'nip44_decrypt' || typeof peer !== 'string' || typeof ciphertext !== 'string')
    return false;
  if (peer.toLowerCase() !== pubkey.toLowerCase()) return false;
  return isSiteData(ciphertext, secretKey, origin);
}
