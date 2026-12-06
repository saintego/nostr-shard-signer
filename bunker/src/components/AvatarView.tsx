import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { avatarMessages } from './AvatarMessages';
import './AvatarView.css';

interface Props {
  avatarUrl: string;
  /** Shows a dot: something in the profile needs the user (the key backup). */
  attention?: boolean;
  /** Approved without a question since the user last looked (#272): a badge. */
  unseen?: number;
  /** The signer is signing or decrypting now: the border turns (#272). */
  signing?: boolean;
  onClick: () => void;
}

export function AvatarView({
  avatarUrl,
  attention = false,
  unseen = 0,
  signing = false,
  onClick,
}: Props) {
  const m = useMessages(avatarMessages);
  const label =
    unseen > 0 ? format(m.approved, { count: unseen }) : attention ? m.openNotBackedUp : m.open;
  return (
    // biome-ignore lint/a11y/useSemanticElements: a view container, sized as one; keys are handled below
    <div
      id="view-avatar"
      className={`view active${signing ? ' signing' : ''}`}
      role="button"
      tabIndex={0}
      aria-label={label}
      aria-busy={signing}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onClick();
        }
      }}
    >
      <img id="avatar-img" src={avatarUrl} alt={m.alt} />
      {attention && <span className="avatar-dot" aria-hidden="true" />}
      {unseen > 0 && (
        <span className="np-badge avatar-badge" aria-hidden="true">
          {unseen > 99 ? '99+' : unseen}
        </span>
      )}
    </div>
  );
}
