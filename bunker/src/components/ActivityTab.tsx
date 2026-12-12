import { kindLabel } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { ACTIVITY_PER_SITE, type ActivityRow } from '../lib/grantsStore';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { Grants } from '../useGrants';
import { activityMessages } from './ActivityMessages';
import './ActivityTab.css';

interface Props {
  readonly origin: string;
  readonly pubkey: string;
  readonly site: string;
  readonly grants: Grants;
}

const hostOf = (origin: string) => {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
};

/** What was signed in the user's name (#230, #272): on this site, and a line per other site. */
export function ActivityTab({ origin, pubkey, site, grants }: Props) {
  const m = useMessages(activityMessages);
  const km = useMessages(approvalMessages);
  const mine = grants.snapshot.activity.filter((a) => a.pubkey === pubkey);
  const here = mine.filter((a) => a.site === origin).sort((a, b) => b.at.localeCompare(a.at));
  const others = new Map<string, ActivityRow[]>();
  for (const a of mine)
    if (a.site !== origin) others.set(a.site, [...(others.get(a.site) ?? []), a]);
  const title = (a: ActivityRow) =>
    a.kind !== null
      ? kindLabel(a.kind, km)
      : a.method.endsWith('decrypt')
        ? m.decrypted
        : m.encrypted;
  return (
    <div className="tab-content activity-tab">
      <h4>{format(m.title, { site })}</h4>
      {here.length === 0 ? (
        <p className="str-hint">{m.empty}</p>
      ) : (
        <ul className="str-list">
          {here.map((a) => (
            <li key={a.id} className="str-list-item activity-item">
              <span className="activity-title">{title(a)}</span>
              <span className="str-hint">{new Date(a.at).toLocaleString()}</span>
              {a.summary && <span className="activity-summary">{a.summary}</span>}
              <span className="activity-chips">
                {a.silent && <span className="str-chip">{m.silent}</span>}
                {a.created && <span className="str-chip">{m.created}</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
      {others.size > 0 && (
        <>
          <h4>{m.other}</h4>
          <ul className="str-list">
            {[...others].map(([s, rows]) => {
              const last =
                rows
                  .map((r) => r.at)
                  .sort()
                  .pop() ?? '';
              return (
                <li key={s} className="str-list-item activity-item">
                  <span className="activity-title">{hostOf(s)}</span>
                  <span className="str-hint">
                    {format(m.otherLine, {
                      count: rows.length,
                      when: last ? new Date(last).toLocaleString() : '',
                    })}
                  </span>
                </li>
              );
            })}
          </ul>
        </>
      )}
      <p className="str-hint">{format(m.kept, { count: ACTIVITY_PER_SITE })}</p>
    </div>
  );
}
