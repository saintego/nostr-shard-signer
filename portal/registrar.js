import { currentPubkey } from './account.js';

// Registrar URL: /nostr-shard-signer/site-config.js.
const { registrarUrl } = window.NOSTR_SHARD_SITE;

let rootMeta = null;

/** The registry's root pubkey and the relays it publishes to. */
export async function fetchRootMeta() {
  if (rootMeta) return rootMeta;
  const res = await fetch(`${registrarUrl}/pubkey`);
  if (!res.ok) throw new Error('Failed to fetch root pubkey from registrar');
  const { pubkey, relays } = await res.json();
  rootMeta = {
    pubkey,
    relays: Array.isArray(relays) && relays.length ? relays : ['wss://relay.damus.io'],
  };
  return rootMeta;
}

/**
 * A registrar request that needs proof of your key (#68): the first POST
 * returns a nonce, the connected Nostr key signs it (kind 27235), and the
 * same request goes again with the nonce and the signed event.
 */
export async function signedPost(path, body, onStep) {
  const post = (payload) =>
    fetch(`${registrarUrl}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  const first = await post(body);
  const challenge = await first.json();
  if (!first.ok || !challenge.nonce) return { ok: false, data: challenge };
  onStep('Waiting for your Nostr signature…');
  let signedEvent;
  try {
    signedEvent = await window.nostr.signEvent({
      kind: 27235,
      content: challenge.nonce,
      // NIP-98 for this request only (#324): no other service can use it, and signers name the registrar.
      tags: [
        ['u', `${registrarUrl}${path}`],
        ['method', 'POST'],
      ],
      created_at: Math.floor(Date.now() / 1000),
      pubkey: currentPubkey(),
    });
  } catch (e) {
    return { ok: false, data: { error: `Signing rejected: ${e?.message || e}` } };
  }
  onStep('Submitting…');
  const second = await post({ ...body, nonce: challenge.nonce, signedEvent });
  return { ok: second.ok, data: await second.json() };
}
