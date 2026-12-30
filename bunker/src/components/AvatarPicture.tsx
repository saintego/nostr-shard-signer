import { useEffect, useState } from 'react';
import { initialOf, mayLoad, pictureUrl } from '../lib/profilePicture';

/** When each address last failed, for as long as the widget is open. */
const failures = new Map<string, number>();

/** Changes when a failed picture may be tried again: back online, or back on the page. */
function useRetries(src: string | null): number {
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!src) return;
    const retry = () => {
      if (failures.has(src) && mayLoad(failures.get(src), Date.now())) setAttempt((n) => n + 1);
    };
    const onOnline = () => {
      if (!failures.delete(src)) return;
      setAttempt((n) => n + 1);
    };
    window.addEventListener('online', onOnline);
    document.addEventListener('visibilitychange', retry);
    return () => {
      window.removeEventListener('online', onOnline);
      document.removeEventListener('visibilitychange', retry);
    };
  }, [src]);
  return attempt;
}

function Photo({ src }: { readonly src: string }) {
  const [state, setState] = useState<'loading' | 'loaded' | 'failed'>(() =>
    mayLoad(failures.get(src), Date.now()) ? 'loading' : 'failed'
  );
  if (state === 'failed') return null;
  return (
    <img
      className="avatar-photo"
      src={src}
      alt="" // the avatar's button has the text
      data-loaded={state === 'loaded'}
      referrerPolicy="no-referrer" // some hosts refuse other sites' pages
      onLoad={() => {
        failures.delete(src);
        setState('loaded');
      }}
      onError={() => {
        failures.set(src, Date.now());
        setState('failed');
      }}
    />
  );
}

/**
 * The user's picture in a circle. Until it has loaded, and when it can't be,
 * their initial or a person icon: never the browser's broken image (#314).
 */
export function AvatarPicture({
  picture,
  name,
}: {
  readonly picture?: string;
  readonly name?: string;
}) {
  const src = pictureUrl(picture);
  const attempt = useRetries(src);
  return (
    <span className="avatar-picture" aria-hidden="true">
      {initialOf(name) ?? (
        <svg viewBox="0 0 24 24" width="28" height="28" fill="currentColor" aria-hidden="true">
          <path d="M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm0 2c-3.3 0-8 1.7-8 5v1h16v-1c0-3.3-4.7-5-8-5Z" />
        </svg>
      )}
      {src && <Photo key={`${src} ${attempt}`} src={src} />}
    </span>
  );
}
