import { useCallback, useEffect, useRef, useState } from 'react';
import type { SetView } from './hookTypes';
import { signerWindowOpen } from './lib/signerWindows';
import type { ViewName } from './types';

/** The page can know of a sign-in or a restored session before the avatar shows. */
const ON_THE_WAY: ReadonlySet<ViewName> = new Set([
  'loading',
  'login',
  'connecting',
  'signing-in',
  'working',
]);
/** Short, so the panel never opens long after the page asked. */
const PENDING_MS = 3000;

/**
 * `NostrBridge.openPanel()` (#221): the page opens the profile panel, as a
 * click on the avatar does. Only from the avatar: never over a question, a
 * sign-in step or an open window. `blocked`: something else shows in the
 * avatar's place.
 */
export function useOpenPanel(view: ViewName, blocked: boolean, setView: SetView) {
  /** The page opened the panel, so its buttons are guarded (`PanelButton`). */
  const [byPage, setByPage] = useState(false);
  // Until when a request made on the way to the avatar still counts.
  const pendingUntilRef = useRef(0);

  const open = useCallback(() => {
    if (blocked || signerWindowOpen()) return;
    setByPage(true);
    // The view now, not the last render's: a question may just have arrived.
    setView((v) => (v === 'avatar' ? 'profile' : v));
  }, [blocked, setView]);

  const onOpenPanel = () => {
    if (view === 'avatar') open();
    else if (ON_THE_WAY.has(view)) pendingUntilRef.current = Date.now() + PENDING_MS;
  };

  useEffect(() => {
    if (ON_THE_WAY.has(view)) return;
    const wanted = Date.now() < pendingUntilRef.current;
    pendingUntilRef.current = 0; // a question or the user's own click came first
    if (wanted && view === 'avatar') open();
  }, [view, open]);

  /** The user clicked the avatar. */
  const onUserOpen = useCallback(() => setByPage(false), []);
  return { byPage, onOpenPanel, onUserOpen };
}
