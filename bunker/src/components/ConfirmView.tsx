import { useState } from 'react';
import type { PendingConfirmation } from '../types';
import { describeRequest, kindLabel } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { groupMessages } from '../lib/groupMessages';
import { groupName, offersAllowAll, reasonText } from '../lib/groupText';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { confirmViewMessages } from './ConfirmViewMessages';
import { GuardedButton } from './GuardedButton';
import { RequestDetails } from './RequestDetails';

interface Props {
  confirmation: PendingConfirmation;
  /** The host page asking. */
  origin: string;
  /** The signed-in user's pubkey: a decrypt of data they encrypted to themselves gets a warning (#63). */
  ownPubkey?: string;
  /** `always`: the user ticked "don't ask again" (lib/remember.ts). */
  onApprove: (always: boolean) => void;
  onReject: () => void;
  /** "Stop asking this site" after refusals in a row (#272): Deny for the request's group. */
  onStopAsking?: () => void;
  /** "Allow all: Posting" (#279): Allow for the request's group, this request included. */
  onAllowGroup?: () => void;
}

export function ConfirmView({
  confirmation,
  origin,
  ownPubkey,
  onApprove,
  onReject,
  onStopAsking,
  onAllowGroup,
}: Props) {
  const {
    method,
    params,
    remember,
    target,
    reason,
    inside,
    stopAsking,
    waiting = 0,
  } = confirmation;
  const gm = useMessages(groupMessages);
  const m = useMessages(confirmViewMessages);
  const requestText = useMessages(approvalMessages);
  const [always, setAlways] = useState(remember?.preselected ?? false);
  const isChat = remember?.what === 'chats';

  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const { title, summary, warning } = isChat
    ? {
        title: format(m.chatTitle, { site }),
        summary: format(m.chatSummary, { site }),
        warning: undefined,
      }
    : describeRequest(method, params, { ownPubkey, site, inside }, requestText);

  // Permission groups (#272): which group it belongs to, and why it asks on its own.
  const why = reasonText(reason, site, gm);
  const stop = stopAsking && target && onStopAsking;
  return (
    <div id="view-confirm" className="view active">
      <p className="str-hint">{format(m.asks, { site })}</p>
      {target && <span className="str-chip confirm-group">{groupName(target, gm)}</span>}
      <h3>{title}</h3>
      {summary && <p className="confirm-summary">{summary}</p>}
      {warning && <p className="str-message str-warning">⚠️&ensp;{warning}</p>}
      {why && why !== warning && <p className="str-message str-warning">{why}</p>}
      <RequestDetails method={method} params={params} />
      {remember && (
        <label className="str-checkbox">
          <input type="checkbox" checked={always} onChange={(e) => setAlways(e.target.checked)} />
          {remember.what === 'chats'
            ? m.chatRemember
            : format(m.kindRemember, { what: kindLabel(remember.what, requestText) })}
        </label>
      )}
      <div className="confirm-actions">
        {stop && (
          <button type="button" className="str-button str-filled" onClick={onStopAsking}>
            {gm.stop}
          </button>
        )}
        <button type="button" className="str-button str-outlined" onClick={onReject}>
          {m.reject}
        </button>
        <GuardedButton
          className={`str-button ${stop ? 'str-outlined' : 'str-filled'}`}
          onClick={() => onApprove(!!remember && always)}
        >
          {m.approve}
        </GuardedButton>
      </div>
      <AllowAll confirmation={confirmation} onAllowGroup={onAllowGroup} />
      {waiting > 0 && (
        <p className="str-hint confirm-waiting">
          {waiting === 1 ? m.waitingOne : format(m.waitingMany, { count: String(waiting) })}
        </p>
      )}
    </div>
  );
}

/** "Allow all: Private chats" (#279), for a request that asks only because of its group's setting. */
function AllowAll({
  confirmation,
  onAllowGroup,
}: {
  readonly confirmation: PendingConfirmation;
  readonly onAllowGroup: (() => void) | undefined;
}) {
  const gm = useMessages(groupMessages);
  if (!onAllowGroup || !offersAllowAll(confirmation)) return null;
  return (
    <GuardedButton className="str-button str-text confirm-allow-all" onClick={onAllowGroup}>
      {format(gm.allowAll, { group: groupName(confirmation.target, gm) })}
    </GuardedButton>
  );
}
