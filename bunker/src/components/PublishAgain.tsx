import { useEffect, useMemo, useState } from 'react';
import { type BackupEvents, POINTERS_FRESH_DAYS } from '../lib/backupEvents';
import { format } from '../lib/i18n';
import { publishToRelay } from '../lib/nostr';
import { publishSpaced, queryRelays, SIGNER_RELAYS } from '../lib/relayPublish';
import {
  checkItems,
  type NewerState,
  type RepublishItem,
  republishItems,
  tickedByDefault,
} from '../lib/republish';
import { useMessages } from '../lib/useMessages';
import { restoreMessages } from './RestoreMessages';

type Messages = (typeof restoreMessages)['en'];

const kindLabel = (m: Messages, item: RepublishItem) => m[`publishKind_${item.kind}`];
const dateOf = (e: { created_at: number }) => new Date(e.created_at * 1000).toLocaleDateString();

/** Sends the ticked events, each to its own relays (grouped by relay set). */
async function sendItems(items: readonly RepublishItem[]): Promise<number> {
  const groups = new Map<string, RepublishItem[]>();
  for (const item of items) {
    const key = item.relays.join(' ');
    groups.set(key, [...(groups.get(key) ?? []), item]);
  }
  const reached = new Set<string>();
  for (const group of groups.values()) {
    const results = await publishSpaced(
      group.map((i) => i.event),
      group[0]?.relays ?? SIGNER_RELAYS,
      { publishOne: publishToRelay }
    );
    for (const r of results) if (r.status !== 'failed') reached.add(r.eventId);
  }
  return reached.size;
}

/**
 * "Publish again" on /restore (#146, #157): the backup's signed events, after
 * reading every relay. Anything with a newer version anywhere is skipped;
 * profiles, follows and relay lists go only when ticked; old link pointers
 * only when asked. No key is used: they're signed already.
 */
export function PublishAgain({ events, createdAt }: { events: BackupEvents; createdAt: string }) {
  const m = useMessages(restoreMessages);
  const items = useMemo(() => republishItems(events, SIGNER_RELAYS), [events]);
  const days = Math.floor((Date.now() - Date.parse(createdAt)) / 86_400_000);
  const fresh = days <= POINTERS_FRESH_DAYS;
  const [states, setStates] = useState<NewerState[] | null>(null);
  const [ticked, setTicked] = useState<boolean[]>([]);
  const [sent, setSent] = useState<'ready' | 'sending' | { ok: number; count: number }>('ready');

  useEffect(() => {
    let stale = false;
    void checkItems(items, (filter, relays) => queryRelays(filter, relays, { all: true })).then(
      (found) => {
        if (stale) return;
        setStates(found);
        setTicked(items.map((item, i) => tickedByDefault(item.kind, found[i] ?? 'unknown', fresh)));
      }
    );
    return () => {
      stale = true;
    };
  }, [items, fresh]);

  if (items.length === 0) return null;
  const chosen = items.filter((_, i) => ticked[i]);
  const send = async () => {
    setSent('sending');
    setSent({ ok: await sendItems(chosen), count: chosen.length });
  };

  return (
    <section className="restore-section">
      <h2 className="str-title">{m.publishTitle}</h2>
      <p>{m.publishExplain}</p>
      {!fresh && events.pointers.length > 0 && (
        <p className="str-message str-warning">
          {format(m.publishOldLinks, { days: String(days) })}
        </p>
      )}
      {states === null ? (
        <p className="str-message str-info">{m.publishChecking}</p>
      ) : (
        <ul className="publish-items">
          {items.map((item, i) => (
            <li key={item.event.id}>
              <label className="str-checkbox">
                <input
                  type="checkbox"
                  checked={ticked[i] ?? false}
                  disabled={states[i] !== 'none' || typeof sent === 'object'}
                  onChange={(e) =>
                    setTicked(ticked.map((t, j) => (j === i ? e.target.checked : t)))
                  }
                />
                <span>
                  {kindLabel(m, item)}, {format(m.publishSaved, { date: dateOf(item.event) })}
                  {states[i] === 'newer' && `: ${m.publishNewer}`}
                  {states[i] === 'unknown' && `: ${m.publishUnknown}`}
                </span>
              </label>
            </li>
          ))}
        </ul>
      )}
      {states !== null && <p className="str-message str-info">{m.publishOldNote}</p>}
      {typeof sent === 'object' ? (
        <p className="str-message str-success">
          {format(m.published, { ok: String(sent.ok), count: String(sent.count) })}
        </p>
      ) : (
        <button
          type="button"
          className="str-button str-tonal"
          disabled={sent === 'sending' || chosen.length === 0}
          onClick={() => void send()}
        >
          {sent === 'sending' ? m.publishing : m.publishButton}
        </button>
      )}
    </section>
  );
}
