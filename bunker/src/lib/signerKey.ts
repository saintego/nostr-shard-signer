// Evolustr's signerKey (#73 D16, #154): the name the signer's vault and every
// app wrap are bound to (the vault's d tag, the wraps' AAD). It must not
// follow the signer's address: a second origin (#92, D18 "same signerKey")
// has to open the same vaults, and changing it would give every user new,
// empty app keys, like changing a derivation label.
//
// FROZEN with D2's labels: never change HOSTED_SIGNER_KEY once users have
// vaults. Passkeys still differ per origin (rpId): on another origin users
// "Add a passkey" again; only the key-protected chain carries across.

/** The hosted signer's signerKey, on every origin it runs on. */
export const HOSTED_SIGNER_KEY = 'https://signer.shardsigner.com';

/** Origins that are the hosted signer. Its second origin (#92) joins this list. */
export const HOSTED_SIGNER_ORIGINS: readonly string[] = ['https://signer.shardsigner.com'];

/** Build-time settings; absent outside Vite (tests run this file in Node). */
const env = ((import.meta as { env?: Record<string, string | undefined> }).env ?? {}) as Record<
  string,
  string | undefined
>;

/**
 * The signerKey for a signer running at `origin`: the hosted signer's
 * constant on its origins; a self-hosted copy's own setting (`configured`,
 * VITE_SIGNER_KEY), or else its own origin.
 */
export function signerKeyFor(origin: string, configured = env.VITE_SIGNER_KEY ?? ''): string {
  if (HOSTED_SIGNER_ORIGINS.includes(origin)) return HOSTED_SIGNER_KEY;
  return configured.trim() || origin;
}
