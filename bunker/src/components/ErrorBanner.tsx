import { useMessages } from '../lib/useMessages';
import { errorBannerMessages } from './ErrorBannerMessages';

interface Props {
  msg: string;
  detail: string;
  collapsed: boolean;
  onDismiss: () => void;
  onExpand: () => void;
}

export function ErrorBanner({ msg, detail, collapsed, onDismiss, onExpand }: Props) {
  const m = useMessages(errorBannerMessages);
  if (collapsed) {
    return (
      <div id="view-button" className="view active">
        <button
          type="button"
          className="str-button str-filled str-danger login-btn"
          onClick={onExpand}
          title={detail || msg}
        >
          ⚠️ {m.unavailable}
        </button>
      </div>
    );
  }
  return (
    <div id="error-banner" className="active">
      <button
        type="button"
        className="str-icon-button err-close"
        onClick={onDismiss}
        aria-label={m.dismiss}
      >
        ×
      </button>
      <span className="err-icon">⚠️</span>
      <p>{msg || m.unexpected}</p>
      {detail && <small>{detail}</small>}
    </div>
  );
}
