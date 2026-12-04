import { useMessages } from '../lib/useMessages';
import { avatarMessages } from './AvatarMessages';

interface Props {
  avatarUrl: string;
  /** Shows a dot: something in the profile needs the user (the key backup). */
  attention?: boolean;
  onClick: () => void;
}

export function AvatarView({ avatarUrl, attention = false, onClick }: Props) {
  const m = useMessages(avatarMessages);
  return (
    // biome-ignore lint/a11y/useSemanticElements: a view container, sized as one; keys are handled below
    <div
      id="view-avatar"
      className="view active"
      role="button"
      tabIndex={0}
      aria-label={attention ? m.openNotBackedUp : m.open}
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
    </div>
  );
}
