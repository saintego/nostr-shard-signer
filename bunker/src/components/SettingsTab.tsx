import type { ReactNode } from 'react';
import type { KeyInfo } from '../types';
import { AutoApproveSetting } from './AutoApproveSetting';
import { ChatAccessSetting } from './ChatAccessSetting';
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
  const site = hostOf(origin);
  return (
    <div className="tab-content">
      <AutoApproveSetting
        key={`kinds-${keyInfo.publicKeyHex}`}
        origin={origin}
        pubkey={keyInfo.publicKeyHex}
        site={site}
        autoApproveKinds={autoApproveKinds}
        onChange={onAutoApproveChange}
      />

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
