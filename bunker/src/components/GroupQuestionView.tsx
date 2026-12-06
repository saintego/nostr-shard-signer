import { groupMessages } from '../lib/groupMessages';
import type { Access, GrantTarget } from '../lib/groups';
import { questionText } from '../lib/groupText';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { PendingConfirmation } from '../types';
import { confirmViewMessages } from './ConfirmViewMessages';
import { GuardedButton } from './GuardedButton';
import { RequestDetails } from './RequestDetails';
import { SiteName } from './SiteName';

interface Props {
  readonly confirmation: PendingConfirmation & {
    readonly target: GrantTarget;
    readonly question: NonNullable<PendingConfirmation['question']>;
  };
  /** The host page asking. */
  readonly origin: string;
  readonly onAnswer: (answer: Access | 'stop') => void;
}

/**
 * A question for a group (#272): Allow, Ask each time or Deny, for this site and
 * identity. Every word is the signer's own; the page supplies only the request.
 */
export function GroupQuestionView({ confirmation, origin, onAnswer }: Props) {
  const { target, question, stopAsking, waiting = 0 } = confirmation;
  const m = useMessages(groupMessages);
  const cm = useMessages(confirmViewMessages);
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const { title, summary, notes } = questionText(target, question, site, m);
  return (
    <div id="view-confirm" className="view active group-question">
      <SiteName origin={origin} />
      <h3>{title}</h3>
      {summary && <p className="confirm-summary">{summary}</p>}
      {notes.map((n) => (
        <p key={n} className="np-message np-warning">
          {n}
        </p>
      ))}
      <RequestDetails method={confirmation.method} params={confirmation.params} />
      <div className="confirm-actions">
        {stopAsking && (
          <button type="button" className="np-button np-filled" onClick={() => onAnswer('stop')}>
            {m.stop}
          </button>
        )}
        <button type="button" className="np-button np-outlined" onClick={() => onAnswer('deny')}>
          {m.deny}
        </button>
        <GuardedButton
          className={`np-button ${stopAsking ? 'np-outlined' : 'np-filled'}`}
          onClick={() => onAnswer('allow')}
        >
          {m.allow}
        </GuardedButton>
      </div>
      {/* Less prominent than Allow and Deny: it can mean a question per message (#283). */}
      <GuardedButton className="np-button np-text group-ask" onClick={() => onAnswer('ask')}>
        {m.ask}
      </GuardedButton>
      <p className="np-hint">
        {m.askHint} {m.changeLater}
      </p>
      {waiting > 0 && (
        <p className="np-hint confirm-waiting">
          {waiting === 1 ? cm.waitingOne : format(cm.waitingMany, { count: String(waiting) })}
        </p>
      )}
    </div>
  );
}
