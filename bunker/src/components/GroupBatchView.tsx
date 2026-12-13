import { useState } from 'react';
import { groupMessages } from '../lib/groupMessages';
import type { JoinedAnswer } from '../lib/groupQueue';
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
  readonly onAnswer: (answers: ReadonlyMap<string, JoinedAnswer>) => void;
}

/**
 * Several groups' questions on one screen (#285): questions that arrive while
 * one is open join it. Each row is Allow or Deny (#297). Chats, Marmot and
 * sync on a site that isn't trusted have no default, and "Allow selected"
 * waits until each has one (#295); other rows start with Allow. Picking the
 * selected choice again leaves the row Not set. The
 * list can grow while it's open: Allow then waits again before it takes a
 * click (its key changes, so its guard starts over).
 */
export function GroupBatchView({ questions, origin, waiting = 0, onAnswer }: Props) {
  const m = useMessages(groupMessages);
  const bm = useMessages(groupBatchMessages);
  const cm = useMessages(confirmViewMessages);
  const [picked, setPicked] = useState<ReadonlyMap<string, JoinedAnswer>>(new Map());
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const answerAll = (pick: (key: string) => JoinedAnswer) =>
    onAnswer(new Map(questions.map((q) => [q.target.key, pick(q.target.key)])));
  /** A row's choice: what the user picked, else Allow, or nothing for chats, Marmot and sync. */
  const current = (q: JoinedQuestion): JoinedAnswer =>
    picked.get(q.target.key) ?? (q.question.choose ? 'unset' : 'allow');
  /** Picking the selected choice again leaves the row Not set (#297). */
  const pick = (q: JoinedQuestion, a: 'allow' | 'deny') =>
    setPicked(new Map([...picked, [q.target.key, current(q) === a ? 'unset' : a]]));
  const toChoose = questions.filter((q) => q.question.choose);
  const open = toChoose.filter((q) => current(q) === 'unset').length;
  const byKey = new Map(questions.map((q) => [q.target.key, q]));
  const selected = (key: string): JoinedAnswer => {
    const q = byKey.get(key);
    return q ? current(q) : 'unset';
  };
  return (
    <div id="view-confirm" className="view active group-question group-batch">
      <SiteName origin={origin} />
      <h3>{format(bm.title, { site })}</h3>
      <ul className="group-batch-list">
        {questions.map((q) => {
          const { target, question } = q;
          const { summary, notes } = questionText(target, question, site, m);
          const name = groupName(target, m);
          return (
            <li key={target.key}>
              <div className="group-batch-choose">
                <span>{name}</span>
                <fieldset className="str-segmented" aria-label={name}>
                  {(['allow', 'deny'] as const).map((a) => (
                    <button
                      key={a}
                      type="button"
                      className="str-segment"
                      aria-pressed={current(q) === a}
                      onClick={() => pick(q, a)}
                    >
                      {m[a]}
                    </button>
                  ))}
                </fieldset>
              </div>
              {summary && <p className="group-batch-summary">{summary}</p>}
              {notes.map((n) => (
                <p key={n} className="str-message str-warning">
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
          className="str-button str-outlined"
          onClick={() => answerAll(() => 'deny')}
        >
          {bm.denyAll}
        </button>
        <GuardedButton
          key={questions.length}
          className="str-button str-filled"
          disabled={open > 0}
          onClick={() => answerAll(selected)}
        >
          {bm.allowSelected}
        </GuardedButton>
      </div>
      {/* Less prominent than Allow and Deny: it can mean a question per message (#283). */}
      <GuardedButton
        key={`ask-${questions.length}`}
        className="str-button str-text group-ask"
        onClick={() => answerAll(() => 'ask')}
      >
        {bm.askAll}
      </GuardedButton>
      <p className="str-hint">
        {toChoose.length > 0 && `${bm.chooseHint} `}
        {bm.hint} {m.askHint}
      </p>
      {waiting > 0 && (
        <p className="str-hint confirm-waiting">
          {waiting === 1 ? cm.waitingOne : format(cm.waitingMany, { count: String(waiting) })}
        </p>
      )}
    </div>
  );
}
