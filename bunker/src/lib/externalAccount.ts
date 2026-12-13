// The extension or bunker account the user chose on this site (#307), kept by
// the signer, not the page: the page can claim any pubkey (#67), so the signer
// switches to an external account on its word only when the user picked that
// one in the widget. Only its pubkey and whether it was the one in use; signing
// stays with the extension or bunker.

const HEX_PUBKEY = /^[0-9a-f]{64}$/;

export interface ExternalChoice {
  readonly pubkey: string;
  /** It was the account in use when the user last chose: a reload goes back to it. */
  readonly active: boolean;
}

const storageKey = (origin: string) => `nss_external_account:${origin}`;

/** This site's choice, or null (none, unreadable, or storage blocked). */
export function loadExternalChoice(origin: string): ExternalChoice | null {
  try {
    const v = JSON.parse(localStorage.getItem(storageKey(origin)) ?? 'null') as {
      pubkey?: unknown;
      active?: unknown;
    } | null;
    if (typeof v?.pubkey !== 'string' || !HEX_PUBKEY.test(v.pubkey)) return null;
    return { pubkey: v.pubkey, active: v.active === true };
  } catch {
    return null;
  }
}

/** Keeps the choice; null forgets it (logged out of it, or it disconnected). */
export function saveExternalChoice(origin: string, choice: ExternalChoice | null): void {
  try {
    if (choice) localStorage.setItem(storageKey(origin), JSON.stringify(choice));
    else localStorage.removeItem(storageKey(origin));
  } catch {
    /* storage blocked: the choice lasts for this page only */
  }
}

/** A page notice the signer accepted (lib/wnjSession): kept when the user chose that account. */
export function keepExternalChoice(
  origin: string,
  accepted: { readonly pubkey: string; readonly activate: boolean; readonly userChoice: boolean }
): void {
  if (accepted.activate && accepted.userChoice)
    saveExternalChoice(origin, { pubkey: accepted.pubkey, active: true });
}

/** The external account is in use again: if it is the user's choice, a reload goes back to it. */
export function resumeExternalChoice(origin: string, pubkey: string): void {
  if (loadExternalChoice(origin)?.pubkey === pubkey)
    saveExternalChoice(origin, { pubkey, active: true });
}

/** Another account came into use: the external one stays listed, no longer the one in use. */
export function backgroundExternalChoice(origin: string): void {
  const choice = loadExternalChoice(origin);
  if (choice?.active) saveExternalChoice(origin, { ...choice, active: false });
}
