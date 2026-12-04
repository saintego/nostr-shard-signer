// "Read and send private chats without asking", per site and identity (#252).
//
// Reading a NIP-17 message takes two decrypts (gift wrap, seal), and sending one
// takes a signed seal per recipient, so a prompt for each makes chat unusable. Once the user allows a site, chat decrypts run without a
// prompt. Only chat content: the signer looks at the decrypted text itself,
// before the page gets it. Anything else (app keys, vaults, private list
// entries, #63) asks as before, so this is no "decrypt anything" permission.

import * as nip44 from 'nostr-tools/nip44';
import { type Event, getEventHash, type UnsignedEvent, verifyEvent } from 'nostr-tools/pure';

const SEAL = 13;
/** Messages inside a seal: chat and file messages (NIP-17), reactions, Marmot group invitations. */
const CHAT_KINDS: ReadonlySet<number> = new Set([7, 14, 15, 444]);

/** A prompt for a chat decrypt: whose chats, and whether "don't ask again" starts ticked. */
export interface ChatRequest {
  readonly pubkey: string;
  readonly preselected: boolean;
}

/** Whether decrypted text is a signed seal, or a message inside one written by `peer`. */
export function isChatContent(plaintext: string, peer: string): boolean {
  try {
    const event = JSON.parse(plaintext) as Partial<Event> | null;
    if (!event || typeof event !== 'object') return false;
    if (event.kind === SEAL) return verifyEvent(event as Event);
    if (!CHAT_KINDS.has(event.kind ?? -1) || 'sig' in event) return false;
    if (event.pubkey !== peer) return false; // NIP-17: the seal's author wrote it
    return event.id === undefined || event.id === getEventHash(event as UnsignedEvent);
  } catch {
    return false; // not JSON, or not an event
  }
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
): ChatRequest | undefined =>
  isSealRequest(method, params) || isChatDecrypt(method, params, secretKey)
    ? { pubkey, preselected: !strict }
    : undefined;

/** Whether the request decrypts chat content. Only NIP-44: NIP-04 text can't be told apart. */
export function isChatDecrypt(method: string, params: string[], secretKey: Uint8Array): boolean {
  if (method !== 'nip44_decrypt') return false;
  const [peer, ciphertext] = params;
  if (typeof peer !== 'string' || typeof ciphertext !== 'string') return false;
  try {
    return isChatContent(
      nip44.decrypt(ciphertext, nip44.getConversationKey(secretKey, peer)),
      peer
    );
  } catch {
    return false; // can't be decrypted: the normal path reports it
  }
}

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

interface Waiting {
  readonly chat?: ChatRequest;
  readonly resolve: () => void;
}

/**
 * Approves the request at the head of the queue. With `remember`, the site may
 * read this identity's chats from now on, and its chat requests already waiting
 * go through too. Returns what is still waiting.
 */
export function approveHead<T extends Waiting>(
  queue: readonly T[],
  origin: string,
  remember: boolean
): T[] {
  const [head, ...rest] = queue;
  head?.resolve();
  const pubkey = head?.chat?.pubkey;
  if (!remember || !pubkey) return rest;
  setChatsAllowed(origin, pubkey, true);
  const isTheirs = (item: T) => item.chat?.pubkey === pubkey;
  for (const item of rest.filter(isTheirs)) item.resolve();
  return rest.filter((item) => !isTheirs(item));
}
