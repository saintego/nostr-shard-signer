import type { ReactNode } from 'react';
import { useMessages } from '../lib/useMessages';
import type { KeyInfo, UserProfile } from '../types';
import { LogoutActions } from './LogoutActions';
import { NpubField } from './NpubField';
import { OpenInTab } from './OpenInTab';
import { profileModalMessages } from './ProfileModalMessages';

interface Props {
  readonly keyInfo: KeyInfo;
  readonly profile: UserProfile;
  /** What signs for an external account, for the text (#169). */
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly identitySection?: ReactNode;
  readonly evolustrSection?: ReactNode;
  readonly onOpenTab?: () => void;
  readonly onLogout: () => void;
  /** Other logins are signed in on this site (#307): Log out of all accounts. */
  readonly onLogoutAll?: () => void;
}

/** The profile panel with an extension or bunker: read-only, as that one signs. */
export function ExternalAccount({
  keyInfo,
  profile,
  nostrSigner,
  identitySection,
  evolustrSection,
  onOpenTab,
  onLogout,
  onLogoutAll,
}: Props) {
  const m = useMessages(profileModalMessages);
  const whereAccounts =
    nostrSigner === 'extension'
      ? m.accountsInExtension
      : nostrSigner === 'bunker'
        ? m.accountsInBunker
        : m.accountsElsewhere;
  return (
    <div className="tab-content">
      <p className="str-hint wnj-via">{m.viaExtension}</p>
      <NpubField npub={keyInfo.npubStr} />
      {profile.name && (
        <div className="str-field">
          <label className="str-label" htmlFor="wnj-name">
            {m.displayName}
          </label>
          <input className="str-input" id="wnj-name" type="text" value={profile.name} disabled />
        </div>
      )}
      {profile.about && (
        <div className="str-field">
          <label className="str-label" htmlFor="wnj-about">
            {m.about}
          </label>
          <textarea className="str-input" id="wnj-about" rows={3} value={profile.about} disabled />
        </div>
      )}
      {profile.lud16 && (
        <div className="str-field">
          <label className="str-label" htmlFor="wnj-lud16">
            {m.lightning}
          </label>
          <input className="str-input" id="wnj-lud16" type="email" value={profile.lud16} disabled />
        </div>
      )}
      <p className="str-hint">{m.signedElsewhere}</p>
      {/* Why there is no "Add or manage identities" here (#169). */}
      <p className="str-hint">{whereAccounts}</p>
      {identitySection}
      {evolustrSection}
      <OpenInTab onOpenTab={onOpenTab} />
      <LogoutActions onLogout={onLogout} onLogoutAll={onLogoutAll} hint={false} />
    </div>
  );
}
