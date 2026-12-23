import { useMessages } from '../lib/useMessages';
import { logoutActionsMessages } from './LogoutActionsMessages';
import './LogoutActions.css';
import { PanelButton } from './PanelButton';

interface Props {
  /** Extra layout class for where it sits (e.g. the Accounts tab's sticky bar). */
  readonly className?: string;
  /** Logs out of the account in use. */
  readonly onLogout: () => void;
  /** Other logins are signed in on this site (#307): logs out of every one of them. */
  readonly onLogoutAll?: () => void;
  /** Shows the hint under a single Log out. */
  readonly hint?: boolean;
}

/**
 * Log out, and with several logins on the site (#307), Log out of all accounts:
 * leaving one account switches to the next, so the person who is done with this
 * browser needs a way out of every one (D6).
 */
export function LogoutActions({ className, onLogout, onLogoutAll, hint = true }: Props) {
  const m = useMessages(logoutActionsMessages);
  const rootClass = className ? `logout-actions ${className}` : 'logout-actions';
  if (!onLogoutAll) {
    return (
      <div className={rootClass}>
        <PanelButton
          type="button"
          className="str-button str-outlined str-danger"
          onClick={onLogout}
        >
          {m.logOut}
        </PanelButton>
        {hint && <p className="str-hint">{m.logOutHint}</p>}
      </div>
    );
  }
  return (
    <div className={rootClass}>
      <PanelButton type="button" className="str-button str-outlined str-danger" onClick={onLogout}>
        {m.logOutThis}
      </PanelButton>
      <p className="str-hint">{m.logOutThisHint}</p>
      <PanelButton type="button" className="str-button str-text str-danger" onClick={onLogoutAll}>
        {m.logOutAll}
      </PanelButton>
      <p className="str-hint">{m.logOutAllHint}</p>
    </div>
  );
}
