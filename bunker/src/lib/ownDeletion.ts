// Whether a deletion (kind 5) removes only what this site published (#272,
// #288): then Posting's Replace covers it; otherwise it asks ('not-own-delete').

import type { SignRequest } from './trustRule';

export interface OwnDeletionFacts {
  /** The signing identity. */
  readonly pubkey: string;
  /** Events this site signed (Activity). */
  readonly signedHere: ReadonlySet<string>;
  /** The id this site signed last at an address, if any. */
  readonly lastSignedAt: (address: string) => string | undefined;
  /**
   * The id of the event now at an address, read from every relay: null when
   * nothing is there, undefined when the relays can't tell.
   */
  readonly currentIdAt: (kind: number, d: string) => Promise<string | null | undefined>;
}

/** `kind:pubkey:d` of an `a` tag, when it names one of the identity's addresses. */
function ownAddress(value: string, pubkey: string): { kind: number; d: string } | null {
  const [kind, author, ...rest] = value.split(':');
  if (!kind || !/^\d+$/.test(kind) || author?.toLowerCase() !== pubkey.toLowerCase()) return null;
  return { kind: Number(kind), d: rest.join(':') };
}

/**
 * Every target is something this site published: an event it signed, or an
 * address whose current event is the one it signed last there. A deletion by
 * address removes every version up to its date (NIP-09), so a site that once
 * wrote a list mustn't delete it after another app replaced it (#288).
 */
export async function deletesOwn(evt: SignRequest, f: OwnDeletionFacts): Promise<boolean> {
  const targets = evt.tags.filter((t) => t[0] === 'e' || t[0] === 'a');
  if (targets.length === 0) return false;
  for (const t of targets) {
    const value = t[1] ?? '';
    if (t[0] === 'e') {
      if (!f.signedHere.has(value)) return false;
      continue;
    }
    const address = ownAddress(value, f.pubkey);
    const last = address ? f.lastSignedAt(value) : undefined;
    if (!address || last === undefined) return false;
    if ((await f.currentIdAt(address.kind, address.d)) !== last) return false;
  }
  return true;
}
