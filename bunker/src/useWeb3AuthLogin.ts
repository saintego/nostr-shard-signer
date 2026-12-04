// The Sign in button: Web3Auth's modal, the shared sign-in sheet, or the page's Nostr signer.
import type { Web3Auth } from '@web3auth/modal';
import { type RefObject, useCallback } from 'react';
import type { PostToParent, SetView, ShowError } from './hookTypes';
import type { Intent } from './lib/siteAccount';
import { setupErrorMessages } from './lib/setupErrorMessages';
import { useMessages } from './lib/useMessages';
import { extractKey, signInProfile } from './lib/web3auth';
import type { useSharedSignIn } from './useSharedSignIn';
import type { useSiteAccount } from './useSiteAccount';

interface Deps {
  readonly shared: boolean;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly web3authRef: RefObject<Web3Auth | null>;
  readonly authFinalRef: RefObject<Promise<boolean>>;
  readonly sharedSignIn: ReturnType<typeof useSharedSignIn>;
  readonly siteAccount: ReturnType<typeof useSiteAccount>;
  readonly postToParent: PostToParent;
  readonly setView: SetView;
  readonly showError: ShowError;
}

/**
 * Closing the social-login popup rejects connect() with 5114 but Web3Auth
 * keeps its modal open on the login options: keep waiting on it (at modal
 * size) until the user connects or closes the modal.
 */
async function connectUntilClosed(w3a: Web3Auth): Promise<void> {
  for (;;) {
    try {
      await w3a.connect();
      return;
    } catch (e) {
      if ((e as { code?: number }).code !== 5114) throw e;
    }
  }
}

type SignInDeps = Pick<Deps, 'authFinalRef' | 'web3authRef' | 'siteAccount' | 'setView'>;

async function signInWith(w3a: Web3Auth, intent: Intent, deps: SignInDeps): Promise<void> {
  await connectUntilClosed(w3a);
  // Web3Auth's modal is gone; a spinner on a card while the key and
  // profile load, at the widget's current size (#212: no shrinking to
  // the button and growing again; 'working' skips the view RESIZE).
  deps.setView('working');
  // Keep the key inside Web3Auth until the registry check is final.
  if (!(await deps.authFinalRef.current) || deps.web3authRef.current !== w3a) return;
  const km = await extractKey(w3a);
  await deps.siteAccount.afterSiteLogin(km, await signInProfile(w3a), intent);
}

/** A failed login, as showError's arguments; null when the user closed it. */
function loginError(
  { name, message = '' }: Error,
  m: typeof setupErrorMessages.en
): Parameters<ShowError> | null {
  if (/cancel|close|dismiss/i.test(message)) return null;
  return [m.loginFailed, message, name === 'KEY_EXPORT_OFF' ? name : 'LOGIN_FAILED'];
}

export function useWeb3AuthLogin({
  shared,
  nostrSigner,
  web3authRef,
  authFinalRef,
  sharedSignIn,
  siteAccount,
  postToParent,
  setView,
  showError,
}: Deps) {
  const m = useMessages(setupErrorMessages);
  const handleConnect = useCallback(
    async (intent: Intent = 'sign-in') => {
      if (shared) return sharedSignIn.openSheet();
      const w3a = web3authRef.current;
      if (!w3a) {
        // Web3Auth setup failed: the Nostr signer is the only way in.
        if (nostrSigner) postToParent({ type: 'OPEN_NOSTR_SIGNER' });
        return;
      }
      // Expand iframe to modal size so Web3Auth's overlay fits
      postToParent({ type: 'RESIZE', state: 'modal' });
      setView('connecting');
      try {
        await signInWith(w3a, intent, { authFinalRef, web3authRef, siteAccount, setView });
      } catch (e) {
        // Revoked while the modal was open: the revocation already set the view.
        if (web3authRef.current !== w3a) return;
        // Restore button size (user cancelled or error)
        setView('login');
        const error = loginError(e as Error, m);
        if (error) showError(...error);
      }
    },
    [
      postToParent,
      showError,
      nostrSigner,
      shared,
      sharedSignIn,
      siteAccount,
      setView,
      web3authRef,
      authFinalRef,
      m,
    ]
  );

  // "Nostr signer or bunker" picked next to Web3Auth's sheet: the bridge opens
  // window.nostr.js on the parent page, and closing Web3Auth rejects connect(),
  // which returns this iframe to the button.
  const handleNostrSigner = useCallback(() => {
    postToParent({ type: 'OPEN_NOSTR_SIGNER' });
    web3authRef.current?.loginModal?.closeModal();
    sharedSignIn.closePanel(); // the widget's own panel (#122)
  }, [postToParent, sharedSignIn, web3authRef]);

  return { handleConnect, handleNostrSigner };
}
