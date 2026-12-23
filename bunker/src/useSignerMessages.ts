// Messages from the page's bridge: session control, and requests to sign or decrypt.
import { useEffect, useRef } from 'react';
import type { PostToParent, SecretKeyRef } from './hookTypes';
import { needsTopLevelPrompt } from './lib/approval';
import { chatRequest } from './lib/chatAccess'; // #252
import { processRpc } from './lib/crypto';
import { declaredToAsk } from './lib/declaredPermissions'; // #286
import { answerEvolustr, isEvolustrMethod } from './lib/evolustr';
import { accessVerdict } from './lib/grantsModel';
import { decideGroups } from './lib/groupCheck'; // #272
import { decidingRow, needsTouch } from './lib/groupParts'; // #295
import { legacyGrant } from './lib/groupLegacy';
import { DENIED } from './lib/groupQueue';
import { type GrantTarget, POPUP_GROUPS, POSTING_KINDS } from './lib/groups';
import { kindRequest, loadRememberedKinds } from './lib/remember'; // #257
import {
  type Decision,
  decideRequest,
  isMarkedUsedElsewhere,
  refusalMessage,
} from './lib/trustCheck'; // the trust rule (#85)
import type { AskReason } from './lib/trustRule';
import { type AcceptedWnj, acceptedWnjPubkey, type WnjTrust } from './lib/wnjSession';
import type { KeyInfo, PendingConfirmation } from './types';
import type { useConfirmations } from './useConfirmations';
import type { useEvolustr } from './useEvolustr';
import type { Grants } from './useGrants';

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
  /** Permission groups for this site (#272). */
  readonly grants: Grants;
  /** The groups the app says it needs (#286), asked with the first group question. */
  readonly declared: readonly GrantTarget[];
  /** The signer is signing or decrypting (+1), or done (-1): the avatar shows it. */
  readonly onSigning: (delta: number) => void;
  /** The user signed in with an extension or bunker on the page. */
  readonly onWnjSession: (accepted: AcceptedWnj) => void;
  readonly onWnjDisconnect: (activeKeyHeld: boolean) => void;
  /** What the user chose about extension or bunker accounts on this site (#67, #307). */
  readonly wnjTrust: () => Omit<WnjTrust, 'holdsKey'>;
  /** NostrBridge.login() / logout(). */
  readonly onOpenLogin: () => void;
  /** NostrBridge.openPanel() (#221). */
  readonly onOpenPanel: () => void;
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

/**
 * Questions about this request alone that go to the popup (#62): chats,
 * Marmot and sync on a site that isn't own, and what always did (decrypts,
 * profile, follows, relay lists, deletions, vaults, seals).
 */
const needsPopup = ({ method, params }: PageRequest, own: boolean, target: GrantTarget) =>
  (!own && POPUP_GROUPS.has(target.group)) || needsTopLevelPrompt(method, params);

/** What Activity keeps of a request: the kind, the event's id, and public text only. */
function activityOf(method: string, result: string) {
  const at = new Date().toISOString();
  if (method !== 'sign_event') return { at, method, kind: null, eventId: null, summary: null };
  try {
    const evt = JSON.parse(result) as { id?: unknown; kind?: unknown; content?: unknown };
    const kind = typeof evt.kind === 'number' ? evt.kind : null;
    const text = typeof evt.content === 'string' ? evt.content.replace(/\s+/g, ' ').trim() : '';
    return {
      at,
      method,
      kind,
      eventId: typeof evt.id === 'string' ? evt.id : null,
      summary: kind !== null && POSTING_KINDS.has(kind) && text ? text.slice(0, 80) : null,
    };
  } catch {
    return { at, method, kind: null, eventId: null, summary: null };
  }
}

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
  grants,
  declared,
  onSigning,
  onWnjSession,
  onWnjDisconnect,
  wnjTrust,
  onOpenLogin,
  onOpenPanel,
  onLogout,
}: Deps) {
  // A ref, so the one listener always runs the latest render's handler.
  const handleMessageRef = useRef<(event: MessageEvent) => void>(() => {});

  useEffect(() => {
    /** Signs or decrypts, answers the page, records it for the trust rule and Activity. */
    const run = async (
      { id, method, params }: PageRequest,
      user: SignedIn,
      record?: Recorder,
      seen: {
        readonly silent: boolean;
        readonly created?: boolean;
        /** The grant that let it through without a question. */
        readonly group?: string;
      } = { silent: false }
    ) => {
      onSigning(1);
      try {
        const result = await processRpc(method, params, user.secretKey, user.pubkey, parentOrigin);
        postToParent({ id, result, error: null });
        record?.(result);
        if (method === 'sign_event') noteSignedEvent(user.pubkey);
        grants.log({
          pubkey: user.pubkey,
          ...activityOf(method, result),
          silent: seen.silent,
          group: seen.silent ? (seen.group ?? null) : null,
          created: seen.created === true,
        });
      } finally {
        onSigning(-1);
      }
    };

    /** Queues a question (#272) and waits for the user's answer. */
    const enqueue = async (
      { id, method, params }: PageRequest,
      extra: Partial<PendingConfirmation>
    ) => {
      if (confirmations.isFull())
        throw new Error('Too many confirmations are waiting for the user');
      postToParent({ type: 'CONFIRM_PENDING', requestId: id });
      await confirmations.enqueue({ method, params, ...extra });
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

    /**
     * The groups the app declared (#286) that are still unset, as questions
     * joining the one for `target` (#285). No request waits on them. A popup
     * question moves the whole question to the popup (#294).
     */
    const askDeclared = (pubkey: string, target: GrantTarget) => {
      const account = grants.account(pubkey);
      const asks = declaredToAsk(
        declared,
        { key: target.key },
        {
          account,
          row: (t) =>
            decidingRow(t, (k) => grants.row(pubkey, k), Date.now()) ??
            legacyGrant(parentOrigin, pubkey, t),
          now: Date.now(),
          popupPrompts,
        }
      );
      for (const { target: t, popup, reconfirm } of asks) {
        if (confirmations.isFull()) return;
        const question = {
          reconfirm,
          otherSites: account.otherSites,
          alsoReading: grants.alsoReading(pubkey),
          choose: !account.own && POPUP_GROUPS.has(t.group),
        };
        const item = { method: 'declared', params: [], pubkey, target: t, popup, question };
        confirmations.enqueue({ ...item, declared: true }).catch(() => {}); // nothing waits on it
      }
    };

    /**
     * A request whose group decides (#272): its setting for this site, or a
     * question. Its part's setting comes first, then its group's (#295).
     */
    const answerGrant = async (request: PageRequest, user: SignedIn, target: GrantTarget) => {
      const account = grants.account(user.pubkey);
      const now = Date.now();
      const row = decidingRow(target, (k) => grants.row(user.pubkey, k), now);
      const verdict = accessVerdict(
        target,
        row ?? legacyGrant(parentOrigin, user.pubkey, target),
        account,
        now,
        popupPrompts
      );
      const sensitive = popupPrompts && needsPopup(request, account.own, target);
      switch (verdict.action) {
        case 'learn':
          grants.setAccess(user.pubkey, target, 'allow', true);
          return true;
        case 'sign':
          // In use: an Allow unused for months goes back to Not set (#295).
          if (row && needsTouch(row, now)) grants.touch(user.pubkey, row);
          return true;
        case 'refuse':
          throw new Error(DENIED);
        case 'ask-request':
          await enqueue(request, { pubkey: user.pubkey, target, popup: sensitive });
          return false;
        case 'ask-group': {
          const popup = verdict.popup || sensitive;
          const asked = enqueue(request, {
            pubkey: user.pubkey,
            target,
            popup,
            question: {
              reconfirm: verdict.reconfirm,
              otherSites: account.otherSites,
              alsoReading: grants.alsoReading(user.pubkey),
              choose: !account.own && POPUP_GROUPS.has(target.group),
            },
          });
          askDeclared(user.pubkey, target); // join this question (#286)
          await asked;
          return false;
        }
      }
    };

    /** Permission groups (#272): what the request is for decides. */
    const answerGroups = async (request: PageRequest, user: SignedIn) => {
      const account = grants.account(user.pubkey);
      const { verdict, record, created } = await decideGroups(request.method, request.params, {
        autoApproveKinds: new Set(),
        pubkey: user.pubkey,
        secretKey: user.secretKey,
        relays: publishRelays,
        origin: parentOrigin,
        records: grants.records(user.pubkey),
        own: account.own,
        evolustr: evolustrRef.current,
        signedHere: grants.signedHere(user.pubkey),
      });
      if (verdict.action === 'kind') return answerRequest(request, user); // a kind it doesn't know
      /** Whether it runs without a question; throws when refused. */
      const pass = async () => {
        if (verdict.action === 'refuse') throw new Error(refusalMessage(verdict.reason));
        if (verdict.action === 'grant') return answerGrant(request, user, verdict.target);
        if (verdict.action !== 'ask') return true;
        const popup = popupPrompts && verdict.popup;
        const { reason, inside } = verdict;
        await enqueue(request, { pubkey: user.pubkey, reason, popup, inside });
        return false;
      };
      try {
        const silent = await pass();
        const group = verdict.action === 'grant' ? verdict.target.key : undefined;
        await run(request, user, record, { silent, created, ...(group ? { group } : {}) });
      } catch (e) {
        postToParent({ id: request.id, result: null, error: (e as Error).message });
      }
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
        records: grants.records(user.pubkey),
      });
      // Always reply to the parent, even if the user rejects.
      try {
        if (decision.action === 'refuse') throw new Error(refusalMessage(decision.reason));
        if (decision.action === 'ask') await ask(request, user, decision.reason);
        await run(request, user, record, { silent: decision.action === 'sign' });
      } catch (e) {
        postToParent({ id: request.id, result: null, error: (e as Error).message });
      }
    };

    /** The bridge's control messages, which have no id or method. False for any other. */
    const handleControl = (data: {
      type?: unknown;
      pubkey?: unknown;
      active?: unknown;
    }): boolean => {
      const holdsKey = !!privateKeyRef.current;
      switch (data.type) {
        case 'WNJ_SESSION': {
          const accepted = acceptedWnjPubkey(data, { holdsKey, ...wnjTrust() }); // #67, #307
          if (accepted) onWnjSession(accepted);
          return true;
        }
        case 'WNJ_DISCONNECT':
          onWnjDisconnect(holdsKey); // #67: when holdsKey, only removes background external entry
          return true;
        case 'OPEN_LOGIN':
          onOpenLogin();
          return true;
        case 'OPEN_PANEL':
          onOpenPanel();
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
      answerSigned(request);
    };

    /** A request to sign or decrypt with the key the signer holds. */
    const answerSigned = (request: PageRequest) => {
      const secretKey = privateKeyRef.current;
      if (!secretKey || !keyInfo)
        return postToParent({ id: request.id, error: 'Not authenticated', result: null });
      const user = { secretKey, pubkey: keyInfo.publicKeyHex };
      return answerGroups(request, user);
    };
  });

  useEffect(() => {
    const listener = (event: MessageEvent) => handleMessageRef.current(event);
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, []);
}
