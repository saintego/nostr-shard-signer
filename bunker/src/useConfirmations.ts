// Requests that need the user's OK: the queue, and the answers.
import { type RefObject, useCallback, useEffect, useRef, useState } from 'react';
import type { SetView } from './hookTypes';
import { approveHead } from './lib/chatAccess'; // #252
import { askInPopup, openConfirmPopup } from './lib/confirmPopup';
import type { SignerPasskeys } from './lib/evolustr';
import type {
  EvolustrAnswer,
  EvolustrPrompt,
  KeyInfo,
  PendingConfirmation,
  ViewName,
} from './types';

// Confirmations waiting for the user beyond this many are refused, so a buggy
// or hostile page can't bury the user in prompts.
const MAX_QUEUED_CONFIRMATIONS = 20;

interface Deps {
  readonly parentOrigin: string;
  readonly keyInfo: KeyInfo | null;
  readonly passkeysRef: RefObject<SignerPasskeys | null>;
  /** The signer's own tab is open (#90): prompts go there. */
  readonly tabConnected: boolean;
  readonly setView: SetView;
}

export function useConfirmations({
  parentOrigin,
  keyInfo,
  passkeysRef,
  tabConnected,
  setView,
}: Deps) {
  const [popupError, setPopupError] = useState('');
  // Requests that need the user's OK wait in a queue and are shown one at a
  // time; the head of the queue is the one on screen.
  const [pendingConf, setPendingConf] = useState<PendingConfirmation | null>(null);
  const confQueueRef = useRef<
    (PendingConfirmation & {
      resolve: (answer?: EvolustrAnswer) => void;
      reject: (e: Error) => void;
    })[]
  >([]);
  // Where to go back to once the queue is empty (the settings, when a passkey
  // step started there).
  const afterConfirmViewRef = useRef<ViewName>('avatar');
  const promptSeqRef = useRef(0);

  const showNextConfirmation = useCallback(() => {
    const queue = confQueueRef.current;
    if (queue.length === 0) {
      setPendingConf(null);
      setView((v) => (v === 'confirm' ? afterConfirmViewRef.current : v));
      return;
    }
    promptSeqRef.current += 1;
    setPopupError('');
    setPendingConf({
      method: queue[0].method,
      params: queue[0].params,
      evolustr: queue[0].evolustr,
      chat: queue[0].chat,
      waiting: queue.length - 1,
      seq: promptSeqRef.current,
    });
    setView('confirm');
  }, [setView]);

  // The session ended: answer every waiting request instead of leaving it hanging.
  const rejectAllConfirmations = useCallback((reason: string) => {
    const queue = confQueueRef.current.splice(0);
    for (const item of queue) item.reject(new Error(reason));
    setPendingConf(null);
  }, []);

  const isFull = useCallback(() => confQueueRef.current.length >= MAX_QUEUED_CONFIRMATIONS, []);

  /** Queues a request and waits for the user's answer; rejects if they refuse. */
  const enqueue = useCallback(
    (item: PendingConfirmation) =>
      new Promise<EvolustrAnswer | undefined>((resolve, reject) => {
        confQueueRef.current.push({ ...item, resolve, reject });
        if (confQueueRef.current.length === 1) showNextConfirmation();
        else setPendingConf((p) => (p ? { ...p, waiting: confQueueRef.current.length - 1 } : p));
      }),
    [showNextConfirmation]
  );

  // Shows an Evolustr prompt in the confirmation queue and waits for the answer.
  const askEvolustr = useCallback(
    async (prompt: EvolustrPrompt): Promise<EvolustrAnswer> => {
      if (isFull()) throw new Error('Too many confirmations are waiting for the user');
      return (await enqueue({ method: 'evolustr', params: [], evolustr: prompt })) ?? 'allow';
    },
    [isFull, enqueue]
  );

  const handleApprove = useCallback(
    (rememberChats = false) => {
      confQueueRef.current = approveHead(confQueueRef.current, parentOrigin, rememberChats);
      showNextConfirmation();
    },
    [parentOrigin, showNextConfirmation]
  );

  const handleReject = useCallback(() => {
    confQueueRef.current.shift()?.reject(new Error('User rejected'));
    showNextConfirmation();
  }, [showNextConfirmation]);

  const handleEvolustrAnswer = useCallback(
    (answer: EvolustrAnswer) => {
      const head = confQueueRef.current[0];
      // A passkey popup must open in this click, or the browser blocks it.
      if (head?.evolustr?.kind === 'gesture' && answer === 'allow')
        passkeysRef.current?.onGesture();
      confQueueRef.current.shift()?.resolve(answer);
      showNextConfirmation();
    },
    [showNextConfirmation, passkeysRef]
  );

  // Shared mode (#62): the prompt opens in a popup; its answer applies to the
  // request it was opened for, even if the queue moved on meanwhile.
  const handleReviewInPopup = useCallback(() => {
    const head = confQueueRef.current[0];
    if (!head) return;
    openConfirmPopup(); // synchronously, in this click
    setPopupError('');
    const request = head.evolustr
      ? { kind: 'evolustr' as const, origin: parentOrigin, prompt: head.evolustr }
      : {
          kind: 'rpc' as const,
          origin: parentOrigin,
          method: head.method,
          params: head.params,
          chat: head.chat,
          ...(keyInfo ? { ownPubkey: keyInfo.publicKeyHex } : {}),
        };
    askInPopup(request).then(
      (answer) => {
        if (confQueueRef.current[0] !== head) return;
        if (head.evolustr)
          handleEvolustrAnswer(
            answer === 'closed' ||
              answer === 'approve' ||
              answer === 'approve-chats' ||
              answer === 'reject' ||
              answer === 'done'
              ? 'deny'
              : answer
          );
        else if (answer === 'approve' || answer === 'approve-chats')
          handleApprove(answer === 'approve-chats');
        else handleReject();
      },
      (e: Error) => setPopupError(e.message)
    );
  }, [parentOrigin, keyInfo, handleApprove, handleReject, handleEvolustrAnswer]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: only when a new prompt arrives (its seq), not on every change to it
  useEffect(() => {
    if (tabConnected && pendingConf) handleReviewInPopup();
  }, [tabConnected, pendingConf?.seq]); // prompts to the tab (#90)

  const handleRejectHead = useCallback(() => {
    if (confQueueRef.current[0]?.evolustr) handleEvolustrAnswer('deny');
    else handleReject();
  }, [handleEvolustrAnswer, handleReject]);

  return {
    pendingConf,
    popupError,
    afterConfirmViewRef,
    isFull,
    enqueue,
    askEvolustr,
    rejectAllConfirmations,
    handleApprove,
    handleReject,
    handleEvolustrAnswer,
    handleReviewInPopup,
    handleRejectHead,
  };
}
