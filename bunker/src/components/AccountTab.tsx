import { type ReactNode, useState } from 'react';
import { dismissSafariNotice, safariNoticeDue } from '../lib/safariNotice';
import { useMessages } from '../lib/useMessages';
import { accountTabMessages } from './AccountTabMessages';
import './AccountTab.css';

interface Props {
  /** This site's identities and switching (shared), or "Use this account on other sites". */
  readonly identitySection?: ReactNode;
  /** Shared sign-in: the window opens straight at Backup (#87, #132). */
  readonly onBackUp?: () => void;
  readonly onLogout: () => void;
  /** "Open in a new tab" (#90), when offered. */
  readonly extra?: ReactNode;
  /** The signer keeps this site's sign-in in the widget (not an extension or bunker account). */
  readonly keepsSignIn?: boolean;
  /** Other independent logins stay signed in on this site (#307). */
  readonly hasOtherAccounts?: boolean;
}

/**
 * The profile panel's first tab (#132): who you are on this site and the
 * account's actions. Log out stays at the window's bottom edge while the rest
 * scrolls, however many identities or notes there are (#301).
 */
export function AccountTab({
  identitySection,
  onBackUp,
  onLogout,
  extra,
  keepsSignIn = false,
  hasOtherAccounts = false,
}: Props) {
  const m = useMessages(accountTabMessages);
  const [safari, setSafari] = useState(() => keepsSignIn && safariNoticeDue());
  return (
    <div className="tab-content account-tab">
      {safari && (
        <div className="str-message str-info safari-notice">
          <span>{m.safariNotice}</span>
          <button
            type="button"
            className="str-button str-text str-small"
            onClick={() => {
              dismissSafariNotice();
              setSafari(false);
            }}
          >
            {m.safariGotIt}
          </button>
        </div>
      )}
      {identitySection}
      {onBackUp && (
        <>
          <button type="button" className="str-button str-tonal" onClick={onBackUp}>
            {m.backUp}
          </button>
          <p className="str-hint">{m.backUpHint}</p>
        </>
      )}
      {extra}
      <div className="account-logout">
        <button type="button" className="str-button str-outlined str-danger" onClick={onLogout}>
          {hasOtherAccounts ? m.logOutThis : m.logOut}
        </button>
        <p className="str-hint">{hasOtherAccounts ? m.logOutThisHint : m.logOutHint}</p>
      </div>
    </div>
  );
}
