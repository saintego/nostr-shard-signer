import { useState } from 'react';
import { KIND_GROUPS, kindLabel } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { format } from '../lib/i18n';
import { loadRememberedKinds, saveRememberedKinds } from '../lib/remember';
import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';

interface Props {
  /** The host page; the setting applies to it only. */
  readonly origin: string;
  /** The identity in use on this site. */
  readonly pubkey: string;
  /** The site's host, for the text. */
  readonly site: string;
  readonly autoApproveKinds: Set<number>;
  readonly onChange: (kinds: Set<number>) => void;
}

const GROUPED = new Set(KIND_GROUPS.flatMap((g) => g.kinds));

/** What this site may sign without asking, with the kinds remembered from prompts (#257). */
export function AutoApproveSetting({ origin, pubkey, site, autoApproveKinds, onChange }: Props) {
  const m = useMessages(profileModalMessages);
  const kindText = useMessages(approvalMessages);
  const [remembered, setRemembered] = useState(() => loadRememberedKinds(origin, pubkey));
  const toggleKinds = (kinds: number[], on: boolean) => {
    const next = new Set(autoApproveKinds);
    for (const k of kinds) on ? next.add(k) : next.delete(k);
    onChange(next);
    if (!on) forget(kinds);
  };
  const forget = (kinds: number[]) => {
    const left = new Set([...remembered].filter((k) => !kinds.includes(k)));
    saveRememberedKinds(origin, pubkey, left);
    setRemembered(left);
  };
  return (
    <section className="settings-section">
      <h4>{m.approveTitle}</h4>
      <p className="np-hint">{format(m.approveHint, { site })}</p>
      {KIND_GROUPS.map(({ kinds, label }) => (
        <label key={kinds.join()} className="np-checkbox">
          <input
            type="checkbox"
            checked={kinds.every((k) => autoApproveKinds.has(k) || remembered.has(k))}
            onChange={(e) => toggleKinds(kinds, e.target.checked)}
          />
          {kindText[label]}
        </label>
      ))}
      {[...remembered]
        .filter((k) => !GROUPED.has(k))
        .map((kind) => (
          <label key={kind} className="np-checkbox">
            <input type="checkbox" checked onChange={() => forget([kind])} />
            {kindLabel(kind, kindText)}
          </label>
        ))}
    </section>
  );
}
