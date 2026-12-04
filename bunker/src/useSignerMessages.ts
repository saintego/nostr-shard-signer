// Messages from the page's bridge: session control, and requests to sign or decrypt.
import { useEffect, useRef } from 'react';
import type { PostToParent, SecretKeyRef } from './hookTypes';
import { chatRequest } from './lib/chatAccess'; // #252
import { processRpc } from './lib/crypto';
import { answerEvolustr, isEvolustrMethod } from './lib/evolustr';
import { decideRequest, isMarkedUsedElsewhere, refusalMessage } from './lib/trustCheck'; // the trust rule (#85)
import { acceptedWnjPubkey } from './lib/wnjSession';
import type { KeyInfo } from './types';
import type { useConfirmations } from './useConfirmations';
import type { useEvolustr } from './useEvolustr';

interface Deps {
  readonly parentOrigin: string;
  readonly privateKeyRef: SecretKeyRef;
  readonly keyInfo: KeyInfo | null;
  readonly autoApproveKinds: Set<number>;
  readonly publishRelays: string[];
  readonly popupPrompts: boolean;
  readonly confirmations: Pick<ReturnType<typeof useConfirmations>, 'isFull' | 'enqueue'>;
  readonly evolustr: Pick<ReturnType<typeof useEvolustr>, 'evolustrRef' | 'waitForEvolustr'>;
  readonly postToParent: PostToParent;
  readonly noteSignedEvent: (pubkey: string) => void;
  /** The user signed in with an extension or bunker on the page. */
  readonly onWnjSession: (pubkey: string) => void;
  readonly onWnjDisconnect: () => void;
  /** NostrBridge.login() / logout(). */
  readonly onOpenLogin: () => void;
  readonly onLogout: () => void;
}

export function useSignerMessages({
  parentOrigin,
  privateKeyRef,
  keyInfo,
  autoApproveKinds,
  publishRelays,
  popupPrompts,
  confirmations,
  evolustr: { evolustrRef, waitForEvolustr },
  postToParent,
  noteSignedEvent,
  onWnjSession,
  onWnjDisconnect,
  onOpenLogin,
  onLogout,
}: Deps) {
  // A ref, so the one listener always runs the latest render's handler.
  const handleMessageRef = useRef<(event: MessageEvent) => void>(() => {});

  useEffect(() => {
    handleMessageRef.current = async (event: MessageEvent) => {
      if (!event.origin || event.origin === 'null') return;
      if (event.origin !== parentOrigin) return;
      if (event.source !== window.parent) return;

      // Guard against non-object payloads (null, primitives, etc.)
      if (!event.data || typeof event.data !== 'object') return;

      // ── WNJ control messages (no id/method) ────────────────────────────────
      if (event.data.type === 'WNJ_SESSION') {
        const pk = acceptedWnjPubkey(event.data, !!privateKeyRef.current);
        if (!pk) return; // #67
        onWnjSession(pk);
        return;
      }
      if (event.data.type === 'OPEN_LOGIN') return onOpenLogin();
      if (event.data.type === 'LOGOUT') return onLogout();
      if (event.data.type === 'WNJ_DISCONNECT') {
        if (privateKeyRef.current) return; // #67: the signer's own session isn't the page's to end
        onWnjDisconnect();
        return;
      }

      // Only requests have a method; THEME and EVOLUSTR_SIGN_RESULT have their own listeners.
      if (typeof event.data.method !== 'string') return;

      const {
        id,
        method,
        params = [],
      } = event.data as {
        id: string | number;
        method: string;
        params: string[];
      };

      const pk = privateKeyRef.current;
      const ki = keyInfo;

      // Evolustr Signer API: works with OAuth and with an extension or
      // bunker. The caller is event.origin, never anything in params.
      if (isEvolustrMethod(method)) {
        const evolustr = evolustrRef.current ?? (await waitForEvolustr());
        return postToParent({
          id,
          ...(await answerEvolustr(evolustr, method, params, event.origin)),
        });
      }

      if (!pk || !ki) {
        postToParent({ id, error: 'Not authenticated', result: null });
        return;
      }

      // The trust rule (#73 D13, #85): sign, ask, or refuse.
      const { decision, record } = await decideRequest(method, params, {
        autoApproveKinds,
        pubkey: ki.publicKeyHex,
        secretKey: pk,
        relays: publishRelays,
        origin: parentOrigin,
      });
      if (decision.action === 'refuse')
        return postToParent({ id, result: null, error: refusalMessage(decision.reason) });
      if (decision.action === 'sign') {
        try {
          const result = await processRpc(method, params, pk, ki.publicKeyHex);
          postToParent({ id, result, error: null });
          record?.(result);
          if (method === 'sign_event') noteSignedEvent(ki.publicKeyHex);
        } catch (e) {
          postToParent({ id, result: null, error: (e as Error).message });
        }
        return;
      }

      if (confirmations.isFull()) {
        postToParent({
          id,
          result: null,
          error: 'Too many confirmations are waiting for the user',
        });
        return;
      }

      // Queue the confirmation and wait for the user's answer; always reply
      // to the parent, even if the user rejects. The bridge stops its RPC
      // timeout on CONFIRM_PENDING: the user may take a while to decide.
      postToParent({ type: 'CONFIRM_PENDING', requestId: id });
      try {
        await confirmations.enqueue({
          method,
          params,
          chat: chatRequest(
            method,
            params,
            pk,
            ki.publicKeyHex,
            popupPrompts || isMarkedUsedElsewhere(ki.publicKeyHex)
          ),
        });
        const rpcResult = await processRpc(method, params, pk, ki.publicKeyHex);
        postToParent({ id, result: rpcResult, error: null });
        record?.(rpcResult);
        if (method === 'sign_event') noteSignedEvent(ki.publicKeyHex);
      } catch (e) {
        postToParent({ id, result: null, error: (e as Error).message });
      }
    };
  });

  useEffect(() => {
    const listener = (event: MessageEvent) => handleMessageRef.current(event);
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, []);
}
