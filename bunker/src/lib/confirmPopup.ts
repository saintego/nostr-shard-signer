// Sensitive prompts in a top-level window on the signer's own origin (#62).
//
// Inside the iframe, the embedding page can hide or cover a prompt so that one
// click approves something the user didn't see. No page can frame or style a
// popup. In shared mode (any site may embed the signer), the iframe shows a
// neutral "Review this request" button instead; its click opens this popup,
// which shows the prompt and sends back the answer. Closing it rejects.
//
// Same pattern as src/lib/passkeyPopup.ts: the popup only serves its opener,
// and only when the opener is this same origin.

import type { EvolustrAnswer, EvolustrPrompt, GroupQuestion, JoinedQuestion } from '../types';
import type { BackupMethod } from './backup';
import type { JoinedAnswer } from './groupQueue';
import type { GroupAskReason } from './groupRule';
import type { GrantTarget } from './groups';
import { openerDocument, sameOpenerDocument } from './openerGuard';
import type { RememberRequest } from './remember';
import { signerWindowDone, trackSignerWindow } from './signerWindows';

export const CONFIRM_PARAM = 'confirm';

/** What the popup shows. `origin` is the verified host page, from the iframe. */
export type ConfirmPopupRequest =
  | {
      kind: 'rpc';
      origin: string;
      method: string;
      params: string[];
      ownPubkey?: string;
      remember?: RememberRequest;
      /** Permission groups (#272): the request's group, a question for it, why it asks. */
      target?: GrantTarget;
      question?: GroupQuestion;
      reason?: GroupAskReason;
      /** Data the user encrypted to themselves: the kind of the event it holds (#299). */
      inside?: number;
      stopAsking?: boolean;
      /** Other groups' questions shown with this one (#285); updates may add more. */
      also?: readonly JoinedQuestion[];
      /** Which prompt this is: an update applies only to the same one. */
      seq?: number;
    }
  | { kind: 'evolustr'; origin: string; prompt: EvolustrPrompt }
  /** "Treat this site like my account's own site" (#272): only confirmed here. */
  | { kind: 'own-site'; origin: string }
  /** Key export; `privateKeyHex` lets the popup encrypt a backup itself. */
  | { kind: 'export'; nsecStr: string; npubStr: string; privateKeyHex: string; shared: boolean };

/**
 * `approve-always`: approve, and don't ask again for requests like it
 * (lib/remember.ts). `*-group`: a group question's answer, `stop-asking`: Deny
 * after refusals (#272).
 */
export type ConfirmPopupAnswer =
  | 'approve'
  | 'approve-always'
  | 'reject'
  | 'allow-group'
  | 'ask-group'
  | 'deny-group'
  | 'stop-asking'
  /** Joined questions (#285): the answers per group key come with it. */
  | 'answer-joined'
  | EvolustrAnswer
  | 'done';

/** The answers to joined questions, per group key: only the groups the popup showed. */
/** `unset`: a row left unticked, Not set (#295). */
export type JoinedAnswers = Readonly<Record<string, JoinedAnswer>>;

/** Sent while the popup stays open (key export). */
export type ConfirmPopupEvent = { backedUp: BackupMethod };

let popup: Window | null = null;
let readyPopup: Window | null = null;

window.addEventListener('message', (e) => {
  if (
    e.source &&
    e.source === popup &&
    e.origin === location.origin &&
    (e.data as { type?: string })?.type === 'CONFIRM_POPUP_READY'
  )
    readyPopup = popup;
});

/**
 * The signer's own tab (#90, D24), when open and connected: prompts go there
 * instead of a popup. Its page serves requests like the popup, but stays open.
 */
export function adoptPromptWindow(w: Window | null): void {
  popup = w;
  readyPopup = w;
}

/** Whether the signer's tab (or a popup) is open to take prompts now. */
export const promptWindowOpen = (): boolean => !!popup && !popup.closed && readyPopup === popup;

/** Opens (or focuses) the popup. Call it synchronously from a click. */
export function openConfirmPopup(): void {
  if (popup && !popup.closed) {
    popup.focus();
    return;
  }
  const url = new URL(location.href);
  const locale = url.searchParams.get('locale');
  url.search = `?${CONFIRM_PARAM}=1`;
  if (locale) url.searchParams.set('locale', locale); // the same language as the widget
  url.hash = '';
  readyPopup = null;
  // Unnamed (#77): the page that embeds the signer could find a named
  // popup with window.open('', name) and navigate it. We keep `popup`.
  popup = trackSignerWindow(window.open(url.toString(), '_blank', 'popup,width=440,height=620'));
}

/** Sends a request to the open popup and waits for the answer; closing it answers "closed". */
export const askInPopup = (
  request: ConfirmPopupRequest,
  onEvent?: (e: ConfirmPopupEvent) => void
): Promise<ConfirmPopupAnswer | 'closed'> => askInPopupWith(request, onEvent).then((r) => r.answer);

export interface PopupReply {
  readonly answer: ConfirmPopupAnswer | 'closed';
  /** With 'answer-joined' (#285). */
  readonly answers?: unknown;
}

/** Sends a new version of the request on screen (#285: more joined questions). */
export function updatePopupRequest(request: ConfirmPopupRequest): void {
  if (popup && !popup.closed && readyPopup === popup)
    popup.postMessage({ type: 'CONFIRM_POPUP_UPDATE', request }, location.origin);
}

/** `askInPopup`, with the answers that come with 'answer-joined'. */
export function askInPopupWith(
  request: ConfirmPopupRequest,
  onEvent?: (e: ConfirmPopupEvent) => void
): Promise<PopupReply> {
  return new Promise((resolve, reject) => {
    const w = popup;
    if (!w || w.closed) {
      reject(
        new Error('The confirmation window was blocked. Allow popups for this site and try again.')
      );
      return;
    }
    let sent = false;
    trackSignerWindow(w);
    const done = () => {
      clearInterval(closedPoll);
      signerWindowDone(w);
      window.removeEventListener('message', listener);
    };
    const send = () => {
      if (sent) return;
      sent = true;
      w.postMessage({ type: 'CONFIRM_POPUP_REQUEST', request }, location.origin);
    };
    const listener = (e: MessageEvent) => {
      if (e.source !== w || e.origin !== location.origin) return;
      const d = e.data as {
        type?: string;
        answer?: ConfirmPopupAnswer;
        answers?: unknown;
        event?: ConfirmPopupEvent;
      };
      if (d?.type === 'CONFIRM_POPUP_READY') return send();
      if (d?.type === 'CONFIRM_POPUP_EVENT' && d.event) return onEvent?.(d.event);
      if (d?.type !== 'CONFIRM_POPUP_ANSWER' || typeof d.answer !== 'string') return;
      done();
      resolve({ answer: d.answer, answers: d.answers });
    };
    // Seen closed twice in a row, so an answer posted just before closing still arrives.
    let closedSeen = 0;
    const closedPoll = setInterval(() => {
      closedSeen = w.closed ? closedSeen + 1 : 0;
      if (closedSeen < 2) return;
      done();
      resolve({ answer: 'closed' });
    }, 300);
    window.addEventListener('message', listener);
    if (readyPopup === w) send();
  });
}

// ── Inside the popup ──────────────────────────────────────────────────────────

export interface ServedRequest {
  request: ConfirmPopupRequest;
  answer: (a: ConfirmPopupAnswer, answers?: JoinedAnswers) => void;
  event: (e: ConfirmPopupEvent) => void;
}

/** A new version of the rpc request on screen: the same prompt (`seq`), more joined questions. */
const isUpdateOf = (
  now: ConfirmPopupRequest,
  next: ConfirmPopupRequest | undefined
): next is ConfirmPopupRequest =>
  now.kind === 'rpc' && next?.kind === 'rpc' && now.seq !== undefined && now.seq === next.seq;

/** Wires the popup page: calls `onRequest` with the opener's request, or null without an opener. */
export function serveConfirmPopup(
  onRequest: (r: ServedRequest | null) => void,
  keepOpen = false
): () => void {
  const opener = window.opener as Window | null;
  if (!opener) {
    onRequest(null);
    return () => {};
  }
  const post = (msg: Record<string, unknown>) => opener.postMessage(msg, location.origin);
  // The request on screen, and how to answer it: an update replaces it (#285).
  let current: ServedRequest | null = null;
  const listener = (e: MessageEvent) => {
    if (e.source !== opener || e.origin !== location.origin) return;
    const d = e.data as { type?: string; request?: ConfirmPopupRequest };
    if (d?.type === 'CONFIRM_POPUP_UPDATE') {
      if (current && isUpdateOf(current.request, d.request)) {
        current = { ...current, request: d.request };
        onRequest(current);
      }
      return;
    }
    if (d?.type !== 'CONFIRM_POPUP_REQUEST' || !d.request) return;
    // Answers go only to the document that asked (#144).
    const asked = openerDocument(opener);
    const post = (msg: Record<string, unknown>) => {
      if (sameOpenerDocument(opener, asked)) opener.postMessage(msg, location.origin);
    };
    current = {
      request: d.request,
      answer: (a, answers) => {
        current = null;
        post({ type: 'CONFIRM_POPUP_ANSWER', answer: a, ...(answers ? { answers } : {}) });
        if (!keepOpen) window.close();
      },
      event: (ev) => post({ type: 'CONFIRM_POPUP_EVENT', event: ev }),
    };
    onRequest(current);
  };
  window.addEventListener('message', listener);
  post({ type: 'CONFIRM_POPUP_READY' });
  return () => window.removeEventListener('message', listener);
}
