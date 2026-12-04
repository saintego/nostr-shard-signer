import type { ReactNode } from 'react';
import { KIND_GROUPS } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { KeyInfo } from '../types';
import { ChatAccessSetting } from './ChatAccessSetting';
import { profileModalMessages } from './ProfileModalMessages';
import { PublishRelaysSetting } from './PublishRelaysSetting';
import { TrustSetting } from './TrustSetting';

interface Props {
  readonly keyInfo: KeyInfo;
  /** The host page; auto-approve settings apply to it only. */
  readonly origin: string;
  readonly publishRelays: string[];
  readonly autoApproveKinds: Set<number>;
  readonly onRelaysChange: (relays: string[]) => void;
  readonly onAutoApproveChange: (kinds: Set<number>) => void;
  /** App data keys (Evolustr). */
  readonly evolustrSection?: ReactNode;
}

const hostOf = (origin: string): string => {
  try {
    return new URL(origin).host;
  } catch (_) {
    return origin;
  }
};

/** The profile panel's settings: what this site may do without asking, and relays. */
export function SettingsTab({
  keyInfo,
  origin,
  publishRelays,
  autoApproveKinds,
  onRelaysChange,
  onAutoApproveChange,
  evolustrSection,
}: Props) {
  const m = useMessages(profileModalMessages);
  const kindText = useMessages(approvalMessages);
  const site = hostOf(origin);
  const toggleKinds = (kinds: number[], on: boolean) => {
    const next = new Set(autoApproveKinds);
    for (const k of kinds) on ? next.add(k) : next.delete(k);
    onAutoApproveChange(next);
  };
  return (
    <div className="tab-content">
      <section className="settings-section">
        <h4>{m.approveTitle}</h4>
        <p className="np-hint">{format(m.approveHint, { site })}</p>
        {KIND_GROUPS.map(({ kinds, label }) => (
          <label key={kinds.join()} className="np-checkbox">
            <input
              type="checkbox"
              checked={kinds.every((k) => autoApproveKinds.has(k))}
              onChange={(e) => toggleKinds(kinds, e.target.checked)}
            />
            {kindText[label]}
          </label>
        ))}
      </section>

      <TrustSetting key={keyInfo.publicKeyHex} pubkey={keyInfo.publicKeyHex} site={site} />
      <ChatAccessSetting
        key={`chat-${keyInfo.publicKeyHex}`}
        origin={origin}
        pubkey={keyInfo.publicKeyHex}
        site={site}
      />

      <PublishRelaysSetting relays={publishRelays} onChange={onRelaysChange} />

      {evolustrSection}
    </div>
  );
}
