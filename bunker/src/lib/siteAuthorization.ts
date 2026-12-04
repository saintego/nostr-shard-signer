// May this site use this clientId? (own-clientId sites)
import { fetchAllowlist, isAllowlisted } from './allowlist';
import { isLocalhostOrigin } from './origin';
import { type Authorization, checkAuthorization } from './registry';
import { REGISTRY_RELAYS, ROOT_PUBKEY_HEX, ROOT_PUBKEY_VALID } from './registryConfig';

export type SiteAuthorization =
  | { readonly ok: true; readonly auth: Authorization }
  | {
      readonly ok: false;
      /** The signer itself is misconfigured: no other sign-in is offered either. */
      readonly fatal: boolean;
      readonly error: readonly [title: string, detail: string, code: string];
    };

const allowed = (): Authorization => ({
  provisional: Promise.resolve(true),
  final: Promise.resolve(true),
});

/**
 * The Web3Auth allowlist or the NIP-33 registry (under the root key built into
 * this signer) must list the origin; a warning names the one that doesn't.
 * Null: cancelled meanwhile.
 */
export async function authorizeSite(
  clientId: string,
  parentOrigin: string,
  isCancelled: () => boolean,
  warn: (code: string, message: string) => void
): Promise<SiteAuthorization | null> {
  const allowlist = await fetchAllowlist(clientId);
  if (isCancelled()) return null;

  const checkRegistry = () =>
    checkAuthorization(clientId, parentOrigin, ROOT_PUBKEY_HEX, REGISTRY_RELAYS);

  // Local testing only: the registrar refuses localhost domains, so a build
  // made with VITE_LOCAL_TEST=true (scripts/local.sh) skips the domain
  // checks for localhost parents. Normal builds never set the flag.
  const localTestBypass =
    import.meta.env.VITE_LOCAL_TEST === 'true' && isLocalhostOrigin(parentOrigin);
  if (localTestBypass)
    console.warn('[signer] VITE_LOCAL_TEST: skipping domain checks for', parentOrigin);

  if (allowlist.status === 'not_found')
    return {
      ok: false,
      fatal: false,
      error: [
        'Unknown clientId',
        'Web3Auth has no project with this clientId.',
        'CLIENT_ID_NOT_FOUND',
      ],
    };
  if (allowlist.status === 'unavailable') {
    console.warn(
      '[signer] Web3Auth allowlist unavailable (%s); using the NIP-33 registry only',
      allowlist.reason
    );
  }
  if (localTestBypass) return { ok: true, auth: allowed() };

  if (allowlist.status === 'ok' && isAllowlisted(allowlist.origins, parentOrigin)) {
    if (!ROOT_PUBKEY_VALID) {
      warn(
        'NOT_IN_REGISTRY',
        'The NIP-33 registry could not be checked: no root registry public key.'
      );
    } else {
      checkRegistry().final.then((ok) => {
        if (!ok && !isCancelled())
          warn(
            'NOT_IN_REGISTRY',
            `"${parentOrigin}" is not registered for this clientId in the NIP-33 registry.`
          );
      });
    }
    return { ok: true, auth: allowed() };
  }

  // Fail closed if the signer was built without a root pubkey.
  if (!ROOT_PUBKEY_VALID)
    return {
      ok: false,
      fatal: true,
      error: [
        'Signer misconfiguration',
        'Missing root registry public key. Build the signer with VITE_ROOT_PUBKEY_HEX.',
        'MISSING_ROOT_PUBKEY',
      ],
    };
  const auth = checkRegistry();
  if (allowlist.status === 'ok') {
    auth.final.then((ok) => {
      if (ok && !isCancelled())
        warn('NOT_ALLOWLISTED', `"${parentOrigin}" is not in this clientId's Web3Auth allowlist.`);
    });
  }
  return { ok: true, auth };
}
