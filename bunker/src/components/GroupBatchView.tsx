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
 * one is open join it. Chats, Marmot and sync on a site that isn't trusted
 * have no default: Allow or Deny each, and "Allow selected" waits until each
 * has one (#295). Other groups start ticked; unticked ones stay Not set. The
 * list can grow while it's open: Allow then waits again before it takes a
 * click (its key changes, so its guard starts over).
 */
export function GroupBatchView({ questions, origin, waiting = 0, onAnswer }: Props) {
  const m = useMessages(groupMessages);
  const bm = useMessages(groupBatchMessages);
  const cm = useMessages(confirmViewMessages);
  const [unticked, setUnticked] = useState<ReadonlySet<string>>(new Set());
  const [chosen, setChosen] = useState<ReadonlyMap<string, 'allow' | 'deny'>>(new Map());
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  const answerAll = (pick: (key: string) => JoinedAnswer) =>
    onAnswer(new Map(questions.map((q) => [q.target.key, pick(q.target.key)])));
  const toggle = (key: string, on: boolean) => {
    const next = new Set(unticked);
    if (on) next.delete(key);
    else next.add(key);
    setUnticked(next);
  };
  const choose = (key: string, access: 'allow' | 'deny') =>
    setChosen(new Map([...chosen, [key, access]]));
  const toChoose = questions.filter((q) => q.question.choose);
  const open = toChoose.filter((q) => !chosen.has(q.target.key)).length;
  const selected = (key: string): JoinedAnswer =>
    chosen.get(key) ?? (unticked.has(key) ? 'unset' : 'allow');
  return (
    <div id="view-confirm" className="view active group-question group-batch">
      <SiteName origin={origin} />
      <h3>{format(bm.title, { site })}</h3>
      <ul className="group-batch-list">
        {questions.map(({ target, question }) => {
          const { summary, notes } = questionText(target, question, site, m);
          const name = groupName(target, m);
          return (
            <li key={target.key}>
              {question.choose ? (
                <div className="group-batch-choose">
                  <span>{name}</span>
                  <fieldset className="np-segmented" aria-label={name}>
                    {(['allow', 'deny'] as const).map((a) => (
                      <button
                        key={a}
                        type="button"
                        className="np-segment"
                        aria-pressed={chosen.get(target.key) === a}
                        onClick={() => choose(target.key, a)}
                      >
                        {m[a]}
                      </button>
                    ))}
                  </fieldset>
                </div>
              ) : (
                <label className="np-checkbox">
                  <input
                    type="checkbox"
                    checked={!unticked.has(target.key)}
                    onChange={(e) => toggle(target.key, e.target.checked)}
                  />
                  <span>{name}</span>
                </label>
              )}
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
          disabled={open > 0}
          onClick={() => answerAll(selected)}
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
        {toChoose.length > 0 && `${bm.chooseHint} `}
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
