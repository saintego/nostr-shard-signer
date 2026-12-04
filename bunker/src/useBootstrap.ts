// What the signer does once when it loads: check the page, then restore the session.
import type { Web3Auth } from '@web3auth/modal';
import { type RefObject, useEffect } from 'react';
import type { PostToParent, SetView, ShowError } from './hookTypes';
import { isNestedFrame, validateEmbedding } from './lib/origin';
import { REGISTRY_RELAYS, ROOT_PUBKEY_HEX, ROOT_PUBKEY_VALID } from './lib/registryConfig';
import { isBlockedBySignedList } from './lib/sharedSignIn';
import { authorizeSite } from './lib/siteAuthorization';
import { extractKey, initWeb3Auth } from './lib/web3auth';
import { restoreWeb3AuthSession } from './lib/web3authRestore';
import type { useSharedSignIn } from './useSharedSignIn';
import type { useSiteAccount } from './useSiteAccount';

// postMessage protocol versions this signer speaks with nostr-bridge.js (see
// PROTOCOL_VERSION there). Keep old versions here while hosted bridges that
// send them may still be cached or pinned.
const SUPPORTED_PROTOCOLS = [1];

interface Deps {
  readonly parentOrigin: string;
  readonly protocol: number;
  readonly clientId: string;
  readonly shared: boolean;
  /** On the built-in block list (#65). */
  readonly blockedBuiltIn: boolean;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly web3authRef: RefObject<Web3Auth | null>;
  readonly authFinalRef: RefObject<Promise<boolean>>;
  readonly sharedSignIn: ReturnType<typeof useSharedSignIn>;
  readonly siteAccount: ReturnType<typeof useSiteAccount>;
  readonly postToParent: PostToParent;
  readonly setView: SetView;
  readonly showError: ShowError;
  readonly failSetup: (msg: string, detail: string, code: string) => void;
  readonly warnParent: (code: string, message: string) => void;
}

export function useBootstrap({
  parentOrigin,
  protocol,
  clientId,
  shared,
  blockedBuiltIn,
  nostrSigner,
  web3authRef,
  authFinalRef,
  sharedSignIn,
  siteAccount,
  postToParent,
  setView,
  showError,
  failSetup,
  warnParent,
}: Deps) {
  // biome-ignore lint/correctness/useExhaustiveDependencies: the bootstrap runs once on mount; later prop changes don't restart it
  useEffect(() => {
    let cancelled = false;

    const showLogin = () => {
      setView('login');
      postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    };

    const bootstrap = async () => {
      // 1. Embedding check
      if (!validateEmbedding(parentOrigin)) {
        showError(
          'Unauthorized context',
          'This signer must be embedded in an authorized page.',
          'NOT_EMBEDDED'
        );
        return;
      }
      // Only the direct parent's origin is known: a third site framing it
      // would control what the user sees around the signer (#62).
      if (isNestedFrame()) {
        showError(
          'Unsupported embedding',
          'The page using this signer must not be inside another frame.',
          'NESTED_FRAME'
        );
        return;
      }

      // 2. Protocol handshake: refuse a bridge this signer can't talk to
      // instead of misreading its messages.
      if (!SUPPORTED_PROTOCOLS.includes(protocol)) {
        showError(
          'Version mismatch',
          `nostr-bridge.js speaks protocol ${protocol}; this signer supports ${SUPPORTED_PROTOCOLS.join(', ')}.`,
          'PROTOCOL_UNSUPPORTED'
        );
        return;
      }
      // Shared mode: the operator's signed block list too (#65).
      const blocked =
        blockedBuiltIn ||
        (shared &&
          ROOT_PUBKEY_VALID &&
          (await isBlockedBySignedList(parentOrigin, ROOT_PUBKEY_HEX, REGISTRY_RELAYS)));
      if (cancelled) return;
      // Blocked: no Google/Apple/X, also when the page passed the shared clientId itself.
      const pageClientId = blocked ? '' : clientId;

      // oauth tells the bridge which Google/Apple/X sign-in the page gets:
      // its own clientId, the shared project, or none.
      postToParent({
        type: 'SIGNER_HELLO',
        protocol,
        oauth: !pageClientId ? 'none' : shared ? 'shared' : 'own',
      });
      if (blocked)
        warnParent(
          'SHARED_BLOCKED',
          "Shared sign-in isn't available for this site. Use your own clientId."
        );

      // 3. No clientId: no Web3Auth, the Sign in button opens the Nostr signer.
      if (!pageClientId) {
        if (!nostrSigner) {
          showError(
            'No sign-in method',
            'No clientId was given and no Nostr signer is available on the page.',
            'NO_SIGN_IN_METHOD'
          );
          return;
        }
        setView('login');
        postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
        return;
      }

      // Shared sign-in (#80): the widget never runs Web3Auth. The global
      // sign-in runs in the signer's popup; here, this site's cache opens
      // with the device secret, or the user signs in.
      if (shared) return sharedSignIn.restore(() => cancelled);

      // Web3Auth init shows no UI and exposes nothing until a session is
      // resolved below, so it runs while the domain is being checked.
      const w3aInit = initWeb3Auth(
        clientId,
        undefined,
        undefined,
        document.documentElement.lang
      ).then(
        (w3a) => ({ w3a, err: null as unknown }),
        (err: unknown) => ({ w3a: null, err })
      );
      console.log('[signer] initWeb3Auth: start');

      // 4–5. Domain authorization (own clientId; shared sign-in, open to every
      // site, returned above).
      const site = await authorizeSite(clientId, parentOrigin, () => cancelled, warnParent);
      if (!site) return;
      if (!site.ok) return site.fatal ? showError(...site.error) : failSetup(...site.error);
      const { auth } = site;
      authFinalRef.current = auth.final;
      const denyDomain = () =>
        failSetup(
          'Access denied',
          `"${parentOrigin}" is not authorized for this clientId.`,
          'DOMAIN_NOT_REGISTERED'
        );

      if (!(await auth.provisional)) {
        if (!cancelled) denyDomain();
        return;
      }
      if (cancelled) return;

      // A newer registry event (from a slower relay) removed this domain:
      // drop Web3Auth so the button falls back like an unregistered domain.
      // No logout — the Web3Auth session belongs to the signer, not this
      // page, and logging out would sign the user out on registered sites.
      let revoked = false;
      auth.final.then((ok) => {
        if (ok || cancelled) return;
        revoked = true;
        console.warn('[signer] registry: newer event revokes', parentOrigin);
        const w3a = web3authRef.current;
        web3authRef.current = null;
        w3a?.loginModal?.closeModal();
        denyDomain();
      });

      // 6. Initialize Web3Auth
      const { w3a: initialized, err: initErr } = await w3aInit;
      if (cancelled || revoked) return;
      if (!initialized) {
        console.error('[signer] initWeb3Auth: error', initErr);
        failSetup(
          'Web3Auth init failed',
          (initErr as Error)?.message ?? String(initErr),
          'WEB3AUTH_INIT_FAILED'
        );
        return;
      }
      console.log('[signer] initWeb3Auth: done');
      const w3a: Web3Auth = initialized;
      web3authRef.current = w3a;

      // 7. Resolve existing session.
      const resolveSession = async () => {
        if (!(await auth.final) || cancelled) return;
        console.log('[signer] resolveSession: extracting key');
        try {
          const km = await extractKey(w3a);
          console.log('[signer] resolveSession: key extracted, pubkey=%s', km.publicKeyHex);
          let w3aProfile: { name?: string; picture?: string } | undefined;
          try {
            const info = await w3a.getUserInfo();
            w3aProfile = { name: info.name || undefined, picture: info.profileImage || undefined };
            console.log('[signer] resolveSession: userInfo ok, name=%s', w3aProfile.name);
          } catch (e) {
            console.warn('[signer] resolveSession: getUserInfo failed', e);
          }
          if (!cancelled) await siteAccount.afterSiteLogin(km, w3aProfile, 'sign-in');
        } catch (e) {
          // A "restored" session whose key call fails expired (C16): rule (B), else Sign in again.
          console.error('[signer] resolveSession: extractKey failed', e);
          if (!cancelled && !(await siteAccount.restoreWithoutSiteLogin())) {
            setView('login');
            postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
          }
        }
      };

      await restoreWeb3AuthSession(w3a, {
        connected: async () => {
          if (!cancelled) await resolveSession();
        },
        noSession: async () => {
          if (!(await siteAccount.restoreWithoutSiteLogin())) showLogin(); // rule (B), #83
        },
        failed: () => {
          if (cancelled) return;
          void siteAccount.restoreWithoutSiteLogin().then((ok) => {
            if (!ok && !cancelled) showLogin();
          });
        },
        timedOut: () => {
          if (!cancelled) showLogin();
        },
      });
    };

    bootstrap().catch((e) => {
      if (!cancelled) showError('Initialization error', (e as Error).message, 'INIT_ERROR');
    });

    return () => {
      cancelled = true;
    };
  }, []); // run once on mount
}
