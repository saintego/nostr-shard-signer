import type { ReactNode } from 'react';
import type { KeyInfo } from '../types';
import { GrantsSetting } from './GrantsSetting';
import type { Grants } from '../useGrants';
import { PublishRelaysSetting } from './PublishRelaysSetting';

interface Props {
  readonly keyInfo: KeyInfo;
  /** The host page; auto-approve settings apply to it only. */
  readonly origin: string;
  readonly publishRelays: string[];
  readonly onRelaysChange: (relays: string[]) => void;
  /** App data keys (Evolustr). */
  readonly evolustrSection?: ReactNode;
  /** Permission groups for this site (#272). */
  readonly grants: Grants;
  readonly popupPrompts: boolean;
}

const hostOf = (origin: string): string => {
  try {
    return new URL(origin).host;
  } catch (_) {
    return origin;
  }
};

/** The profile panel's settings: what this site may do (#295), and relays. */
export function SettingsTab({
  keyInfo,
  origin,
  publishRelays,
  onRelaysChange,
  evolustrSection,
  grants,
  popupPrompts,
}: Props) {
  const site = hostOf(origin);
  const pubkey = keyInfo.publicKeyHex;
  return (
    <div className="tab-content">
      <GrantsSetting
        key={`grants-${pubkey}`}
        origin={origin}
        pubkey={pubkey}
        site={site}
        grants={grants}
        popupPrompts={popupPrompts}
      />
      <PublishRelaysSetting relays={publishRelays} onChange={onRelaysChange} />

      {evolustrSection}
    </div>
  );
}
