// Requests that need the user's OK: the queue, and the answers.
import { type RefObject, useCallback, useEffect, useRef, useState } from 'react';
import type { SetView } from './hookTypes';
import { askInPopupWith, openConfirmPopup, updatePopupRequest } from './lib/confirmPopup';
import type { SignerPasskeys } from './lib/evolustr';
import { nextRefusals, STOP_ASKING_AFTER } from './lib/grantsModel';
import {
  answerGroup,
  answerJoined,
  inPopup,
  type JoinedAnswer,
  joined,
  parseJoinedAnswers,
  widgetAnswers,
} from './lib/groupQueue';
import type { Access, GrantTarget } from './lib/groups';
import { approveHead } from './lib/remember';
import type {
  EvolustrAnswer,
  EvolustrPrompt,
  JoinedQuestion,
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
  /** Keeps the user's answer to a group question for this site (#272). */
  readonly onGroupAnswer: (pubkey: string, target: GrantTarget, access: Access) => void;
}

const EVOLUSTR_ANSWERS: readonly string[] = ['allow', 'allow-sk', 'allow-passkey', 'deny'];
const isEvolustrAnswer = (answer: string): answer is EvolustrAnswer =>
  EVOLUSTR_ANSWERS.includes(answer);

/** The popup's answers to a group question (#272). */
const GROUP_ANSWERS: Record<string, Access | 'stop'> = {
  'allow-group': 'allow',
  'ask-group': 'ask',
  'deny-group': 'deny',
  'stop-asking': 'stop',
};

/** What the popup shows for a request (#62), with its group's question (#272). */
const popupRequest = (
  head: PendingConfirmation,
  origin: string,
  stopAsking: boolean,
  ownPubkey: string | undefined,
  also: readonly JoinedQuestion[],
  seq: number
) => ({
  kind: 'rpc' as const,
  origin,
  method: head.method,
  params: head.params,
  remember: head.remember,
  ...(head.target ? { target: head.target } : {}),
  ...(head.question ? { question: head.question } : {}),
  ...(head.reason ? { reason: head.reason } : {}),
  ...(head.inside !== undefined ? { inside: head.inside } : {}),
  stopAsking,
  ...(ownPubkey ? { ownPubkey } : {}),
  ...(also.length > 0 ? { also } : {}),
  seq,
});

/**
 * The other groups' questions shown with the head (#285), how many others
 * wait, and whether one of them moves the question to the popup (#294).
 */
function headGroup(queue: readonly PendingConfirmation[]) {
  const group = joined(queue);
  const also = group
    .slice(1)
    .flatMap((q) => (q.target && q.question ? [{ target: q.target, question: q.question }] : []));
  return {
    also,
    waiting: Math.max(0, queue.length - Math.max(1, group.length)),
    popup: inPopup(group),
  };
}

const refusalKey = (item: { pubkey?: string; target?: GrantTarget }) =>
  item.target ? `${item.pubkey ?? ''}|${item.target.key}` : null;

export function useConfirmations({
  parentOrigin,
  keyInfo,
  passkeysRef,
  tabConnected,
  setView,
  onGroupAnswer,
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
  // The popup showing the head, if any: questions joining it are sent there too (#285).
  const inPopupRef = useRef<{
    head: unknown;
    send: (also: readonly JoinedQuestion[]) => void;
  } | null>(null);
  // Where to go back to once the queue is empty (the settings, when a passkey
  // step started there).
  const afterConfirmViewRef = useRef<ViewName>('avatar');
  const promptSeqRef = useRef(0);
  // Refusals in a row per identity and group, on this page (#272 C).
  const refusalsRef = useRef(new Map<string, number>());
  const stopsAsking = useCallback((item: { pubkey?: string; target?: GrantTarget }) => {
    const key = refusalKey(item);
    return key !== null && (refusalsRef.current.get(key) ?? 0) >= STOP_ASKING_AFTER;
  }, []);
  const countAnswer = useCallback(
    (item: { pubkey?: string; target?: GrantTarget }, refused: boolean) => {
      const key = refusalKey(item);
      if (key) refusalsRef.current.set(key, nextRefusals(refusalsRef.current.get(key), refused));
    },
    []
  );

  const showNextConfirmation = useCallback(() => {
    const queue = confQueueRef.current;
    // A declared group (#286) is asked only next to a request's question.
    while (queue[0]?.declared) queue.shift()?.resolve();
    if (queue.length === 0) {
      setPendingConf(null);
      setView((v) => (v === 'confirm' ? afterConfirmViewRef.current : v));
      return;
    }
    promptSeqRef.current += 1;
    setPopupError('');
    const { resolve: _resolve, reject: _reject, ...head } = queue[0];
    const { also, waiting, popup } = headGroup(queue);
    setPendingConf({
      ...head,
      stopAsking: stopsAsking(head),
      ...(also.length > 0 ? { also } : {}),
      ...(popup ? { popup } : {}),
      waiting,
      seq: promptSeqRef.current,
    });
    setView('confirm');
  }, [setView, stopsAsking]);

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
        const queue = confQueueRef.current;
        queue.push({ ...item, resolve, reject });
        if (queue.length === 1) return showNextConfirmation();
        // A question for another group joins the one on screen (#285); one
        // that needs the popup moves it there: "Review in the signer's window" (#294).
        const { also, waiting, popup } = headGroup(queue);
        setPendingConf((p) =>
          p
            ? { ...p, ...(also.length > 0 ? { also } : {}), ...(popup ? { popup } : {}), waiting }
            : p
        );
        if (inPopupRef.current?.head === queue[0]) inPopupRef.current.send(also);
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
    (always = false) => {
      const head = confQueueRef.current[0];
      if (head) countAnswer(head, false);
      confQueueRef.current = approveHead(confQueueRef.current, parentOrigin, always);
      showNextConfirmation();
    },
    [parentOrigin, showNextConfirmation, countAnswer]
  );

  const handleReject = useCallback(() => {
    const head = confQueueRef.current.shift();
    if (head) countAnswer(head, true);
    head?.reject(new Error('User rejected'));
    showNextConfirmation();
  }, [showNextConfirmation, countAnswer]);

  /** A group question's answer (#272); "Stop asking this site" sets Deny. */
  const handleGroupAnswer = useCallback(
    (answer: Access | 'stop') => {
      const head = confQueueRef.current[0];
      if (!head?.target || !head.pubkey) return handleReject();
      const access = answer === 'stop' ? 'deny' : answer;
      onGroupAnswer(head.pubkey, head.target, access);
      countAnswer(head, access === 'deny');
      confQueueRef.current = answerGroup(confQueueRef.current, access);
      showNextConfirmation();
    },
    [onGroupAnswer, countAnswer, handleReject, showNextConfirmation]
  );

  /**
   * Joined questions' answers (#285), per group key: only the groups shown.
   * `fromPopup`: the signer's popup answered; the widget can't answer for a
   * group that needs the popup.
   */
  const handleJoinedAnswer = useCallback(
    (given: ReadonlyMap<string, JoinedAnswer>, fromPopup = false) => {
      const queue = confQueueRef.current;
      const answers = fromPopup ? given : widgetAnswers(queue, given);
      for (const q of joined(queue)) {
        const access = q.target && answers.get(q.target.key);
        // Unticked: nothing is kept, and it isn't a refusal (#285).
        if (!access || access === 'unset' || !q.target || !q.pubkey) continue;
        onGroupAnswer(q.pubkey, q.target, access);
        countAnswer(q, access === 'deny');
      }
      confQueueRef.current = answerJoined(queue, answers);
      showNextConfirmation();
    },
    [onGroupAnswer, countAnswer, showNextConfirmation]
  );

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
    const seq = promptSeqRef.current;
    const rpcRequest = (also: readonly JoinedQuestion[]) =>
      popupRequest(head, parentOrigin, stopsAsking(head), keyInfo?.publicKeyHex, also, seq);
    const request = head.evolustr
      ? { kind: 'evolustr' as const, origin: parentOrigin, prompt: head.evolustr }
      : rpcRequest(headGroup(confQueueRef.current).also);
    if (!head.evolustr)
      inPopupRef.current = { head, send: (also) => updatePopupRequest(rpcRequest(also)) };
    const onRpcAnswer = (answer: string, answers: unknown) => {
      const group = GROUP_ANSWERS[answer];
      const joinedAnswers = answer === 'answer-joined' ? parseJoinedAnswers(answers) : null;
      if (joinedAnswers) handleJoinedAnswer(joinedAnswers, true);
      else if (group) handleGroupAnswer(group);
      else if (answer === 'approve' || answer === 'approve-always')
        handleApprove(answer === 'approve-always');
      else handleReject();
    };
    askInPopupWith(request).then(
      ({ answer, answers }) => {
        if (inPopupRef.current?.head === head) inPopupRef.current = null;
        if (confQueueRef.current[0] !== head) return;
        if (head.evolustr) handleEvolustrAnswer(isEvolustrAnswer(answer) ? answer : 'deny');
        else onRpcAnswer(answer, answers);
      },
      (e: Error) => setPopupError(e.message)
    );
  }, [
    parentOrigin,
    keyInfo,
    handleApprove,
    handleReject,
    handleEvolustrAnswer,
    handleGroupAnswer,
    handleJoinedAnswer,
    stopsAsking,
  ]);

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
    handleGroupAnswer,
    handleJoinedAnswer,
    handleReviewInPopup,
    handleRejectHead,
  };
}
