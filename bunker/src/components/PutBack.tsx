import { useEffect, useState } from 'react';
import type { GlobalList, ListedIdentity } from '../lib/globalListModel';
import { format } from '../lib/i18n';
import { applyPutBack, isEmptyPlan, type PutBackPlan, putBackPlan } from '../lib/restoreList';
import { useMessages } from '../lib/useMessages';
import { restoreMessages } from './RestoreMessages';

type State = 'idle' | 'working' | 'done' | 'unsynced';

/**
 * /restore with a backup file (#137): what the backup has and the account's
 * live list lacks, and a button that writes it back. Shown only when
 * something is missing.
 */
export function PutBack({
  backup,
  list,
  onWritten,
  onError,
}: {
  readonly backup: readonly ListedIdentity[];
  /** The account's live list, as /restore opened it. */
  readonly list: Promise<GlobalList> | null;
  /** The list was closed to wait for its sync: /restore opens it again. */
  readonly onWritten: () => void;
  readonly onError: (message: string) => void;
}) {
  const m = useMessages(restoreMessages);
  const [plan, setPlan] = useState<PutBackPlan | null>(null);
  const [state, setState] = useState<State>('idle');

  useEffect(() => {
    let stale = false;
    void list
      ?.then(async (l) => {
        // An unsynced list may look empty: then nothing is "missing" for sure.
        if (l.synced !== 'Synced' && l.synced !== 'NoRelays') return;
        const [live, unpaired] = await Promise.all([l.load(), l.unpaired()]);
        if (!stale) setPlan(putBackPlan(backup, live, unpaired));
      })
      .catch(() => {}); // no list: nothing to compare with
    return () => {
      stale = true;
    };
  }, [backup, list]);

  if (state === 'done') return <p className="str-message str-success">{m.putBackDone}</p>;
  if (state === 'unsynced') return <p className="str-message str-warning">{m.putBackUnsynced}</p>;
  if (!plan || isEmptyPlan(plan) || !list) return null;

  const putBack = async () => {
    setState('working');
    try {
      const l = await list;
      await applyPutBack(l, plan);
      // The list lives in memory: closing waits for the writes to reach the relay.
      const synced = await l.close();
      onWritten();
      setState(synced === 'Synced' || synced === 'NoRelays' ? 'done' : 'unsynced');
    } catch (e) {
      setState('idle');
      onError((e as Error)?.message ?? String(e));
    }
  };

  return (
    <section className="restore-section">
      <h2 className="str-title">{m.putBackTitle}</h2>
      {plan.identities.length + plan.pairings.length > 0 && (
        <p>
          {format(m.putBackMissing, {
            identities: String(plan.identities.length),
            sites: String(plan.pairings.length),
          })}
        </p>
      )}
      {plan.marks.length > 0 && <p>{format(m.putBackMarked, { n: String(plan.marks.length) })}</p>}
      <button
        type="button"
        className="str-button str-filled"
        disabled={state === 'working'}
        onClick={() => void putBack()}
      >
        {state === 'working' ? m.putBackWorking : m.putBackButton}
      </button>
    </section>
  );
}
