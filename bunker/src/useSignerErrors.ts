// The error card, and what the page's console hears about problems.
import { useCallback, useState } from 'react';
import type { PostToParent, SetView } from './hookTypes';

export function useSignerErrors(
  nostrSigner: 'bunker' | 'extension' | null,
  postToParent: PostToParent,
  setView: SetView
) {
  const [error, setError] = useState<{ msg: string; detail: string } | null>(null);
  // The error card is modal-sized; collapsed, it shrinks to a button-sized pill
  // so it no longer covers the host page (most of the screen on a phone).
  const [errorCollapsed, setErrorCollapsed] = useState(false);
  // Set when Web3Auth setup failed but a Nostr signer (window.nostr.js or an
  // extension) is on the page: the Sign in button then opens that signer.
  const [setupError, setSetupError] = useState<string | null>(null);

  // code is also posted to the parent as SIGNER_ERROR, so nostr-bridge.js can
  // log it with a fix hint in the host page's console (where developers look).
  const showError = useCallback(
    (msg: string, detail = '', code = 'SIGNER_ERROR') => {
      setError({ msg, detail });
      setErrorCollapsed(false);
      setView('error');
      postToParent({ type: 'SIGNER_ERROR', code, message: detail ? `${msg}: ${detail}` : msg });
    },
    [postToParent, setView]
  );

  // Non-fatal setup problems, logged in the host page's console by nostr-bridge.js.
  const warnParent = useCallback(
    (code: string, message: string) => {
      console.warn('[signer]', code, message);
      postToParent({ type: 'SIGNER_WARNING', code, message });
    },
    [postToParent]
  );

  // Setup failures (unregistered domain, Web3Auth init) only rule out Web3Auth
  // sign-in. With a Nostr signer on the page, keep the Sign in button and route
  // it there instead of blocking the widget with the error card.
  const failSetup = useCallback(
    (msg: string, detail: string, code: string) => {
      if (!nostrSigner) {
        showError(msg, detail, code);
        return;
      }
      const message = detail ? `${msg}: ${detail}` : msg;
      setSetupError(message);
      postToParent({ type: 'SIGNER_ERROR', code, message });
      // A WNJ_SESSION may already have switched the view to the avatar.
      setView((v) => (v === 'loading' || v === 'connecting' || v === 'signing-in' ? 'login' : v));
      postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    },
    [nostrSigner, showError, postToParent, setView]
  );

  return { error, errorCollapsed, setErrorCollapsed, setupError, showError, warnParent, failSetup };
}
