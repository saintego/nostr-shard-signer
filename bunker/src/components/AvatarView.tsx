import { useMessages } from '../lib/useMessages';
import { avatarMessages } from './AvatarMessages';
import { AvatarPicture } from './AvatarPicture';
import './AvatarView.css';

interface Props {
  /** The profile's picture and name, from the relays. */
  picture?: string;
  name?: string;
  /** Shows a dot: something in the profile needs the user (the key backup). */
  attention?: boolean;
  /** A permission was first used without a question since the user last looked (#272): a dot. */
  unseen?: boolean;
  /** The signer is signing or decrypting now: the border turns (#272). */
  signing?: boolean;
  onClick: () => void;
}

export function AvatarView({
  picture,
  name,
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
      <AvatarPicture picture={picture} name={name} />
      {attention && <span className="avatar-dot" aria-hidden="true" />}
      {unseen && <span className="avatar-new" aria-hidden="true" />}
    </div>
  );
}
