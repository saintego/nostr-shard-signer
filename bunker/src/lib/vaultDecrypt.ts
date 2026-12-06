// The Sync decrypt (#287, evolustr #79): whether a decrypt opens this app's own
// vault, checked after decrypting, inside the signer, before the page gets the text.

import type { EvolustrSigner } from '@evolustr/signer';
import { processRpc } from './crypto';

export interface VaultDecryptDeps {
  readonly pubkey: string;
  readonly secretKey: Uint8Array;
  /** The page asking, as Evolustr knows callers. */
  readonly caller: Parameters<EvolustrSigner['checkVaultSecret']>[0];
  readonly evolustr: Pick<EvolustrSigner, 'isOwnVaultCiphertext' | 'checkVaultSecret'> | null;
}

/**
 * The ciphertext is in the caller's vault, and once decrypted it is a v2
 * secret naming the caller's app and matching its vault. A site can copy
 * another app's wrap into its own vault, so being in the vault isn't enough;
 * anything else asks as a private decrypt (#63).
 */
export async function isOwnVaultDecrypt(
  method: string,
  params: readonly string[],
  deps: VaultDecryptDeps
): Promise<boolean> {
  const [peer, ciphertext] = params;
  if (method !== 'nip44_decrypt' || !deps.evolustr || typeof ciphertext !== 'string') return false;
  if (typeof peer !== 'string' || peer.toLowerCase() !== deps.pubkey.toLowerCase()) return false;
  try {
    if (!(await deps.evolustr.isOwnVaultCiphertext(deps.caller, ciphertext))) return false;
    const plaintext = await processRpc(method, [...params], deps.secretKey, deps.pubkey);
    return await deps.evolustr.checkVaultSecret(deps.caller, plaintext);
  } catch {
    return false;
  }
}
