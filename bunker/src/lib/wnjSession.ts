// The page's word on which extension or bunker user is signed in (WNJ_SESSION,
// WNJ_DISCONNECT). The page could claim any pubkey (#67): the signer activates
// it only while it holds no key of its own or the user explicitly asked to add
// a Nostr signer (#307). A background notice (active: false) only lists the
// external account in the switcher without switching away from the active key.

const HEX_PUBKEY = /^[0-9a-f]{64}$/;

export interface AcceptedWnj {
  readonly pubkey: string;
  /** True when the signer should make this external account active now. */
  readonly activate: boolean;
}

/** The pubkey the page reports, or null when the signer must ignore it. */
export function acceptedWnjPubkey(
  data: { pubkey?: unknown; active?: unknown },
  signerHoldsKey: boolean,
  userRequestedExternal = false
): AcceptedWnj | null {
  if (typeof data.pubkey !== 'string' || !HEX_PUBKEY.test(data.pubkey)) return null;
  if (data.active === false) return { pubkey: data.pubkey, activate: false };
  if (signerHoldsKey && !userRequestedExternal) return null;
  return { pubkey: data.pubkey, activate: true };
}
