import { useMessages } from '../lib/useMessages';
import { avatarMessages } from './AvatarMessages';
import './AvatarView.css';

interface Props {
  avatarUrl: string;
  /** Shows a dot: something in the profile needs the user (the key backup). */
  attention?: boolean;
  /** A permission was first used without a question since the user last looked (#272): a dot. */
  unseen?: boolean;
  /** The signer is signing or decrypting now: the border turns (#272). */
  signing?: boolean;
  onClick: () => void;
}

export function AvatarView({
  avatarUrl,
  attention = false,
  unseen = false,
  signing = false,
  onClick,
}: Props) {
  const m = useMessages(avatarMessages);
  const label = unseen ? m.approved : attention ? m.openNotBackedUp : m.open;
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
      {unseen && <span className="avatar-new" aria-hidden="true" />}
    </div>
  );
}
