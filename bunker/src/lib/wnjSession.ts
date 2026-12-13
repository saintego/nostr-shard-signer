// The page's word on which extension or bunker user is signed in (WNJ_SESSION,
// WNJ_DISCONNECT). The page could claim any pubkey (#67), so the signer switches
// to it only when that can't take anything from the user:
// - the user just asked in the widget to add an extension or bunker;
// - it is the external account the user chose on this site, and it was the one
//   in use (a reload, #307);
// - the signer holds no key of its own: nothing to switch away from.
// A background notice (active: false) only lists the external account in the
// switcher, and only the one the user chose: the page never adds an account there.
import type { ExternalChoice } from './externalAccount';

const HEX_PUBKEY = /^[0-9a-f]{64}$/;

/** What the signer knows when a notice comes in. */
export interface WnjTrust {
  /** The signer holds a key of its own (a Web3Auth account is in use). */
  readonly holdsKey: boolean;
  /** The user asked in the widget to add an extension or bunker, not answered yet. */
  readonly userAsked: boolean;
  /** The external account the user chose on this site (lib/externalAccount). */
  readonly chosen: ExternalChoice | null;
}

export interface AcceptedWnj {
  readonly pubkey: string;
  /** True when the signer should make this external account active now. */
  readonly activate: boolean;
  /** The user chose it (in the widget, now or before): the signer keeps it for this site. */
  readonly userChoice: boolean;
}

/** The pubkey the page reports, or null when the signer must ignore it. */
export function acceptedWnjPubkey(
  data: { pubkey?: unknown; active?: unknown },
  trust: WnjTrust
): AcceptedWnj | null {
  if (typeof data.pubkey !== 'string' || !HEX_PUBKEY.test(data.pubkey)) return null;
  const pubkey = data.pubkey;
  const chosen = trust.chosen?.pubkey === pubkey ? trust.chosen : null;
  if (data.active === false) return chosen ? { pubkey, activate: false, userChoice: true } : null;
  if (trust.userAsked || chosen?.active) return { pubkey, activate: true, userChoice: true };
  if (!trust.holdsKey) return { pubkey, activate: true, userChoice: false };
  return null;
}
