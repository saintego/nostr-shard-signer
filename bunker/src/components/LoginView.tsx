import { format } from '../lib/i18n';
import type { Provider } from '../lib/popupLogin';
import { useMessages } from '../lib/useMessages';
import { providerName } from './AccountQuestionView';
import { linkingMessages } from './LinkingMessages';
import { loginViewMessages } from './LoginViewMessages';
import './LoginView.css';

interface Props {
  onConnect: () => void;
  /** Sites with their own clientId: Sign up next to Sign in (#73 D5; Sign in never creates an account). */
  onSignUp?: () => void;
  // Why Web3Auth sign-in is unavailable, when the button falls back to the Nostr signer.
  notice?: string | null;
  /** The page remembers a sign-in here that the browser forgot (Safari quits it): "Sign in again". */
  again?: boolean;
  /** The provider the page remembers (#149): "Continue with Google", the panel one tap away. */
  provider?: Provider;
  onProvider?: () => void;
}

export function LoginView({
  onConnect,
  onSignUp,
  notice,
  again = false,
  provider,
  onProvider,
}: Props) {
  const m = useMessages(loginViewMessages);
  const lm = useMessages(linkingMessages);
  if (provider && onProvider) {
    return (
      <div id="view-button" className="view active">
        <div className="login-split">
          <button
            type="button"
            className="str-button str-filled login-btn login-provider"
            onClick={onProvider}
            title={m.signedOutHint}
          >
            {format(m.continueWith, { provider: providerName(provider, lm) })}
          </button>
          <button
            type="button"
            className="str-button str-tonal login-btn login-other"
            onClick={onConnect}
            title={m.otherWays}
            aria-label={m.otherWays}
          >
            {m.other}
          </button>
        </div>
      </div>
    );
  }
  const signIn = (
    <button
      type="button"
      className="str-button str-filled login-btn"
      onClick={onConnect}
      title={notice || (again ? m.signedOutHint : undefined)}
    >
      {again ? m.signInAgain : m.signIn}
    </button>
  );
  return (
    <div id="view-button" className="view active">
      {onSignUp ? (
        <div className="login-split">
          <button type="button" className="str-button str-tonal login-btn" onClick={onSignUp}>
            {m.signUp}
          </button>
          {signIn}
        </div>
      ) : (
        signIn
      )}
    </div>
  );
}
