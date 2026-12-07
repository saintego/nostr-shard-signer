import { type EventTemplate, finalizeEvent, nip04, nip44 } from 'nostr-tools';
import { bytesToHex } from './hex';
import { siteNonce } from './siteData';

export async function processRpc(
  method: string,
  params: string[],
  privateKeyBytes: Uint8Array,
  publicKeyHex: string,
  /** The page asking: what it encrypts to the user is marked as its own (#294). */
  origin?: string
): Promise<string> {
  switch (method) {
    case 'get_public_key':
      return publicKeyHex;

    case 'sign_event': {
      const template = JSON.parse(params[0]) as EventTemplate & { pubkey?: string };
      // Each request is bound to the identity active when it arrived (#73 D14):
      // an event for another identity is refused, an empty pubkey is fine.
      if (template?.pubkey && template.pubkey !== publicKeyHex)
        throw new Error('Refused: the event is for another identity');
      const signed = finalizeEvent(template, privateKeyBytes);
      return JSON.stringify(signed);
    }

    case 'nip04_encrypt':
      return nip04.encrypt(bytesToHex(privateKeyBytes), params[0], params[1]);

    case 'nip04_decrypt':
      return nip04.decrypt(bytesToHex(privateKeyBytes), params[0], params[1]);

    case 'nip44_encrypt': {
      const ck = nip44.v2.utils.getConversationKey(privateKeyBytes, params[0]);
      const toSelf = origin !== undefined && params[0]?.toLowerCase() === publicKeyHex;
      return nip44.v2.encrypt(
        params[1],
        ck,
        toSelf ? await siteNonce(privateKeyBytes, origin) : undefined
      );
    }

    case 'nip44_decrypt': {
      const ck = nip44.v2.utils.getConversationKey(privateKeyBytes, params[0]);
      return nip44.v2.decrypt(params[1], ck);
    }

    default:
      throw new Error(`Unknown method: ${method}`);
  }
}
