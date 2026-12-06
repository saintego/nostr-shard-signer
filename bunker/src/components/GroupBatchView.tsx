import { useState } from 'react';
import { groupMessages } from '../lib/groupMessages';
import type { Access } from '../lib/groups';
import { groupName, questionText } from '../lib/groupText';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { JoinedQuestion } from '../types';
import { confirmViewMessages } from './ConfirmViewMessages';
import { groupBatchMessages } from './GroupBatchViewMessages';
import { GuardedButton } from './GuardedButton';
import { SiteName } from './SiteName';
import './GroupBatchView.css';

interface Props {
  /** The questions on screen, the head of the queue first. */
  readonly questions: readonly JoinedQuestion[];
  /** The host page asking. */
  readonly origin: string;
  readonly waiting?: number;
  /** One answer per group shown, by grant key: only the groups on screen. */
  readonly onAnswer: (answers: ReadonlyMap<string, Access>) => void;
}

/**
 * Several groups' questions on one screen (#285): questions that arrive while
 * one is open join it. Every group is ticked; unticked ones are denied. The
 * list can grow while it's open: Allow then waits again before it takes a
 * click (its key changes, so its guard starts over).
 */
export function GroupBatchView({ questions, origin, waiting = 0, onAnswer }: Props) {
  const m = useMessages(groupMessages);
  const bm = useMessages(groupBatchMessages);
  const cm = useMessages(confirmViewMessages);
  const [unticked, setUnticked] = useState<ReadonlySet<string>>(new Set());
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const answerAll = (pick: (key: string) => Access) =>
    onAnswer(new Map(questions.map((q) => [q.target.key, pick(q.target.key)])));
  const toggle = (key: string, on: boolean) => {
    const next = new Set(unticked);
    if (on) next.delete(key);
    else next.add(key);
    setUnticked(next);
  };
  return (
    <div id="view-confirm" className="view active group-question group-batch">
      <SiteName origin={origin} />
      <h3>{format(bm.title, { site })}</h3>
      <ul className="group-batch-list">
        {questions.map(({ target, question }) => {
          const { summary, notes } = questionText(target, question, site, m);
          return (
            <li key={target.key}>
              <label className="np-checkbox">
                <input
                  type="checkbox"
                  checked={!unticked.has(target.key)}
                  onChange={(e) => toggle(target.key, e.target.checked)}
                />
                <span>{groupName(target, m)}</span>
              </label>
              {summary && <p className="group-batch-summary">{summary}</p>}
              {notes.map((n) => (
                <p key={n} className="np-message np-warning">
                  {n}
                </p>
              ))}
            </li>
          );
        })}
      </ul>
      <div className="confirm-actions">
        <button
          type="button"
          className="np-button np-outlined"
          onClick={() => answerAll(() => 'deny')}
        >
          {bm.denyAll}
        </button>
        <GuardedButton
          key={questions.length}
          className="np-button np-filled"
          onClick={() => answerAll((key) => (unticked.has(key) ? 'deny' : 'allow'))}
        >
          {bm.allowSelected}
        </GuardedButton>
      </div>
      {/* Less prominent than Allow and Deny: it can mean a question per message (#283). */}
      <GuardedButton
        key={`ask-${questions.length}`}
        className="np-button np-text group-ask"
        onClick={() => answerAll(() => 'ask')}
      >
        {bm.askAll}
      </GuardedButton>
      <p className="np-hint">
        {bm.hint} {m.askHint}
      </p>
      {waiting > 0 && (
        <p className="np-hint confirm-waiting">
          {waiting === 1 ? cm.waitingOne : format(cm.waitingMany, { count: String(waiting) })}
        </p>
      )}
    </div>
  );
}
