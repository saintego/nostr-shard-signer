// Messages from the page's bridge: session control, and requests to sign or decrypt.
import { useEffect, useRef } from 'react';
import type { PostToParent, SecretKeyRef } from './hookTypes';
import { chatRequest } from './lib/chatAccess'; // #252
import { processRpc } from './lib/crypto';
import { answerEvolustr, isEvolustrMethod } from './lib/evolustr';
import { kindRequest, loadRememberedKinds } from './lib/remember'; // #257
import {
  type Decision,
  decideRequest,
  isMarkedUsedElsewhere,
  refusalMessage,
} from './lib/trustCheck'; // the trust rule (#85)
import type { AskReason } from './lib/trustRule';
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

interface PageRequest {
  readonly id: string | number;
  readonly method: string;
  readonly params: string[];
}
interface SignedIn {
  readonly secretKey: Uint8Array;
  readonly pubkey: string;
}
type Recorder = Decision['record'];

/** A message object from the page that embeds the signer, and nobody else. */
const isFromPage = (event: MessageEvent, parentOrigin: string): boolean =>
  !!event.origin &&
  event.origin !== 'null' &&
  event.origin === parentOrigin &&
  event.source === window.parent &&
  !!event.data &&
  typeof event.data === 'object';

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
    /** Signs or decrypts, answers the page, and records it for the trust rule. */
    const run = async ({ id, method, params }: PageRequest, user: SignedIn, record?: Recorder) => {
      const result = await processRpc(method, params, user.secretKey, user.pubkey);
      postToParent({ id, result, error: null });
      record?.(result);
      if (method === 'sign_event') noteSignedEvent(user.pubkey);
    };

    /** Queues the confirmation and waits for the user's answer. */
    const ask = async ({ id, method, params }: PageRequest, user: SignedIn, reason: AskReason) => {
      if (confirmations.isFull())
        throw new Error('Too many confirmations are waiting for the user');
      // The bridge stops its RPC timeout on this: the user may take a while to decide.
      postToParent({ type: 'CONFIRM_PENDING', requestId: id });
      const { secretKey, pubkey } = user;
      const usedElsewhere = isMarkedUsedElsewhere(pubkey);
      const strict = popupPrompts || usedElsewhere;
      const remember =
        chatRequest(method, params, secretKey, pubkey, strict) ??
        (method === 'sign_event'
          ? kindRequest(params, reason, { pubkey, usedElsewhere, strict })
          : undefined);
      await confirmations.enqueue({ method, params, remember });
    };

    // The trust rule (#73 D13, #85): sign, ask, or refuse.
    const answerRequest = async (request: PageRequest, user: SignedIn) => {
      const { decision, record } = await decideRequest(request.method, request.params, {
        autoApproveKinds: new Set([
          ...autoApproveKinds,
          ...loadRememberedKinds(parentOrigin, user.pubkey),
        ]),
        pubkey: user.pubkey,
        secretKey: user.secretKey,
        relays: publishRelays,
        origin: parentOrigin,
      });
      // Always reply to the parent, even if the user rejects.
      try {
        if (decision.action === 'refuse') throw new Error(refusalMessage(decision.reason));
        if (decision.action === 'ask') await ask(request, user, decision.reason);
        await run(request, user, record);
      } catch (e) {
        postToParent({ id: request.id, result: null, error: (e as Error).message });
      }
    };

    /** The bridge's control messages, which have no id or method. False for any other. */
    const handleControl = (data: { type?: unknown; pubkey?: unknown }): boolean => {
      const holdsKey = !!privateKeyRef.current;
      switch (data.type) {
        case 'WNJ_SESSION': {
          const pk = acceptedWnjPubkey(data, holdsKey); // #67
          if (pk) onWnjSession(pk);
          return true;
        }
        case 'WNJ_DISCONNECT':
          if (!holdsKey) onWnjDisconnect(); // #67: the signer's own session isn't the page's to end
          return true;
        case 'OPEN_LOGIN':
          onOpenLogin();
          return true;
        case 'LOGOUT':
          onLogout();
          return true;
        default:
          return false;
      }
    };

    // Evolustr Signer API: works with OAuth and with an extension or
    // bunker. The caller is the page's origin, never anything in params.
    const answerEvolustrRequest = async ({ id, method, params }: PageRequest, caller: string) => {
      const evolustr = evolustrRef.current ?? (await waitForEvolustr());
      postToParent({ id, ...(await answerEvolustr(evolustr, method, params, caller)) });
    };

    handleMessageRef.current = async (event: MessageEvent) => {
      if (!isFromPage(event, parentOrigin) || handleControl(event.data)) return;
      // Only requests have a method; THEME and EVOLUSTR_SIGN_RESULT have their own listeners.
      const { id, method, params = [] } = event.data;
      if (typeof method !== 'string') return;
      const request: PageRequest = { id, method, params };
      if (isEvolustrMethod(method)) return answerEvolustrRequest(request, event.origin);
      const secretKey = privateKeyRef.current;
      if (secretKey && keyInfo)
        return answerRequest(request, { secretKey, pubkey: keyInfo.publicKeyHex });
      postToParent({ id, error: 'Not authenticated', result: null });
    };
  });

  useEffect(() => {
    const listener = (event: MessageEvent) => handleMessageRef.current(event);
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, []);
}
