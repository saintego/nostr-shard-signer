// "Read and send private chats without asking", per site and identity (#252).
//
// Reading a NIP-17 message takes two decrypts (gift wrap, seal), and sending one
// takes a signed seal per recipient, so a prompt for each makes chat unusable. Once the user allows a site, chat decrypts run without a
// prompt. Only chat content: the signer looks at the decrypted text itself,
// before the page gets it. Anything else (app keys, vaults, private list
// entries, #63) asks as before, so this is no "decrypt anything" permission.

import * as nip44 from 'nostr-tools/nip44';
import {
  type Event,
  getEventHash,
  getPublicKey,
  type UnsignedEvent,
  verifyEvent,
} from 'nostr-tools/pure';
import type { RememberRequest } from './remember';

const SEAL = 13;
/**
 * The user's own copies of a chat's messages (#293, #297): chat and file
 * messages (NIP-17), reactions, deletions, edits, Marmot group invitations,
 * and hide, mute and app data in a chat (43, 44, 78). Only these:
 * other apps keep private data encrypted to the user too (drafts, NIP-37), and
 * it can look like a message the user wrote.
 */
const OWN_CHAT_KINDS: ReadonlySet<number> = new Set([5, 7, 14, 15, 43, 44, 78, 444, 1009]);

/**
 * Marmot device links (the stufftr kit's `chat-marmot/src/deviceLinks.ts`, #299): a
 * device that sets up Marmot asks the account's other devices for their groups
 * with a message to the user's own key. It holds a key package (public anyway)
 * and group ids.
 */
const DEVICE_LINK = 4459;

/** A message inside a seal (NIP-17): unsigned, written by the seal's author `peer`, its id right if it has one. */
function isRumorBy(event: Partial<Event>, peer: string): boolean {
  if (typeof event.kind !== 'number' || 'sig' in event || event.pubkey !== peer) return false;
  return event.id === undefined || event.id === getEventHash(event as UnsignedEvent);
}

const parseEvent = (plaintext: string): Partial<Event> | undefined => {
  try {
    const event = JSON.parse(plaintext) as unknown;
    return event && typeof event === 'object' ? (event as Partial<Event>) : undefined;
  } catch {
    return undefined; // not JSON
  }
};

/**
 * Whether decrypted text is a signed seal, or a message inside one written by
 * `peer`. A message from someone else is chat content whatever its kind (#293):
 * the seal proves who wrote it. `self`: the user's own key, whose copies keep to
 * the chat kinds.
 */
export function isChatContent(plaintext: string, peer: string, self?: string): boolean {
  const event = parseEvent(plaintext);
  if (!event) return false;
  if (event.kind === SEAL) return verifyEvent(event as Event);
  if ((self === undefined || peer === self) && !OWN_CHAT_KINDS.has(event.kind ?? -1)) return false;
  return isRumorBy(event, peer);
}

/**
 * What a NIP-44 decrypt holds, read in the signer before the page gets it:
 * `chat` content, a Marmot device link the user sent themselves (#299), or
 * something else; for the user's own data, `kind` is the kind of the event
 * inside, if it is one, which the question names. Undefined: not a NIP-44 decrypt, or it can't be decrypted.
 */
export type DecryptContent =
  | { readonly what: 'chat' }
  | { readonly what: 'marmot' }
  | { readonly what: 'other'; readonly kind?: number };

export function decryptContent(
  method: string,
  params: string[],
  secretKey: Uint8Array
): DecryptContent | undefined {
  if (method !== 'nip44_decrypt') return undefined;
  const [peer, ciphertext] = params;
  if (typeof peer !== 'string' || typeof ciphertext !== 'string') return undefined;
  let plaintext: string;
  try {
    plaintext = nip44.decrypt(ciphertext, nip44.getConversationKey(secretKey, peer));
  } catch {
    return undefined; // can't be decrypted: the normal path reports it
  }
  const self = getPublicKey(secretKey);
  if (isChatContent(plaintext, peer, self)) return { what: 'chat' };
  if (peer !== self) return { what: 'other' };
  const event = parseEvent(plaintext);
  if (event?.kind === DEVICE_LINK && isRumorBy(event, peer)) return { what: 'marmot' };
  const kind = event?.kind;
  return typeof kind === 'number' && Number.isSafeInteger(kind) && kind >= 0
    ? { what: 'other', kind }
    : { what: 'other' };
}

/**
 * Whether the request signs a seal (NIP-59): how a private message is sent. Its
 * text is encrypted to the recipient, who isn't named, so it can't be shown. A
 * seal has no tags and is of no use outside a private message.
 */
export function isSealRequest(method: string, params: string[]): boolean {
  if (method !== 'sign_event') return false;
  try {
    const event = JSON.parse(params[0] ?? '') as { kind?: unknown; tags?: unknown };
    return event.kind === SEAL && Array.isArray(event.tags) && event.tags.length === 0;
  } catch {
    return false;
  }
}

/** The prompt's chat part, if the request reads or sends a private chat message; `strict`: "don't ask again" starts unticked. */
export const chatRequest = (
  method: string,
  params: string[],
  secretKey: Uint8Array,
  pubkey: string,
  strict: boolean
): RememberRequest | undefined =>
  isSealRequest(method, params) || isChatDecrypt(method, params, secretKey)
    ? { pubkey, what: 'chats', preselected: !strict }
    : undefined;

/** Whether the request decrypts chat content. Only NIP-44: NIP-04 text can't be told apart. */
export const isChatDecrypt = (method: string, params: string[], secretKey: Uint8Array): boolean =>
  decryptContent(method, params, secretKey)?.what === 'chat';

const storageKey = (origin: string, pubkey: string) => `nss_chat_access:${origin}:${pubkey}`;

export function areChatsAllowed(origin: string, pubkey: string): boolean {
  try {
    return localStorage.getItem(storageKey(origin, pubkey)) === '1';
  } catch {
    return false;
  }
}

export function setChatsAllowed(origin: string, pubkey: string, allowed: boolean): void {
  try {
    if (allowed) localStorage.setItem(storageKey(origin, pubkey), '1');
    else localStorage.removeItem(storageKey(origin, pubkey));
  } catch {
    // storage blocked: the next message asks again
  }
}
