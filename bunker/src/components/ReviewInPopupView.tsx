import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { GuardedButton } from './GuardedButton';
import { reviewInPopupMessages } from './ReviewInPopupMessages';

interface Props {
  /** The host page asking. */
  origin: string;
  waiting?: number;
  /** Opens the popup; called synchronously from the click. */
  onReview: () => void;
  onReject: () => void;
  error?: string;
}

/**
 * Shared mode (#62): a sensitive request is shown in a separate window the page
 * can't cover. Here only a neutral button opens it.
 */
export function ReviewInPopupView({ origin, waiting = 0, onReview, onReject, error }: Props) {
  const m = useMessages(reviewInPopupMessages);
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  return (
    <div id="view-confirm" className="view active">
      <p className="str-hint">{format(m.asks, { site })}</p>
      <h3>{m.review}</h3>
      <p className="confirm-summary">{m.explain}</p>
      {error && <p className="str-message str-warning">⚠️&ensp;{error}</p>}
      <div className="confirm-actions">
        <button type="button" className="str-button str-outlined" onClick={onReject}>
          {m.reject}
        </button>
        <GuardedButton className="str-button str-filled" id="review-request" onClick={onReview}>
          {m.review}
        </GuardedButton>
      </div>
      {waiting > 0 && (
        <p className="str-hint confirm-waiting">
          {waiting === 1 ? m.waitingOne : format(m.waitingMany, { count: waiting })}
        </p>
      )}
    </div>
  );
}
