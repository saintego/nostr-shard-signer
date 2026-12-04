import { useState } from 'react';
import type { PendingConfirmation } from '../types';
import { describeRequest } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { confirmViewMessages } from './ConfirmViewMessages';
import { GuardedButton } from './GuardedButton';

interface Props {
  confirmation: PendingConfirmation;
  /** The host page asking. */
  origin: string;
  /** The signed-in user's pubkey: a decrypt of data they encrypted to themselves gets a warning (#63). */
  ownPubkey?: string;
  /** `rememberChats`: the user ticked "don't ask again" for private chats (#252). */
  onApprove: (rememberChats: boolean) => void;
  onReject: () => void;
}

export function ConfirmView({ confirmation, origin, ownPubkey, onApprove, onReject }: Props) {
  const { method, params, chat, waiting = 0 } = confirmation;
  const m = useMessages(confirmViewMessages);
  const requestText = useMessages(approvalMessages);
  const [remember, setRemember] = useState(chat?.preselected ?? false);

  let detail: string;
  try {
    if (method === 'sign_event') {
      detail = JSON.stringify(JSON.parse(params[0]), null, 2);
    } else {
      detail = `Method: ${method}\n\nParams:\n${JSON.stringify(params, null, 2)}`;
    }
  } catch (_) {
    detail = `Method: ${method}`;
  }

  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const { title, summary, warning } = chat
    ? {
        title: format(m.chatTitle, { site }),
        summary: format(m.chatSummary, { site }),
        warning: undefined,
      }
    : describeRequest(method, params, { ownPubkey, site }, requestText);

  return (
    <div id="view-confirm" className="view active">
      <p className="np-hint">{format(m.asks, { site })}</p>
      <h3>{title}</h3>
      {summary && <p className="confirm-summary">{summary}</p>}
      {warning && <p className="np-message np-warning">⚠️&ensp;{warning}</p>}
      <details className="confirm-details">
        <summary>{m.details}</summary>
        <pre id="confirm-detail">{detail}</pre>
      </details>
      {chat && (
        <label className="np-checkbox">
          <input
            type="checkbox"
            checked={remember}
            onChange={(e) => setRemember(e.target.checked)}
          />
          {m.chatRemember}
        </label>
      )}
      <div className="confirm-actions">
        <button type="button" className="np-button np-outlined" onClick={onReject}>
          {m.reject}
        </button>
        <GuardedButton
          className="np-button np-filled"
          onClick={() => onApprove(!!chat && remember)}
        >
          {m.approve}
        </GuardedButton>
      </div>
      {waiting > 0 && (
        <p className="np-hint confirm-waiting">
          {waiting === 1 ? m.waitingOne : format(m.waitingMany, { count: String(waiting) })}
        </p>
      )}
    </div>
  );
}
