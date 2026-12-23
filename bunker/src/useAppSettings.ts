import { useMemo } from 'react';
import type { PostToParent, SetView } from './hookTypes';

/**
 * "App settings" (#221): the page opens its own settings; the signer never
 * shows them. Undefined unless the page asked for the button.
 */
export function useAppSettings(
  enabled: boolean | undefined,
  postToParent: PostToParent,
  setView: SetView
): (() => void) | undefined {
  return useMemo(() => {
    if (!enabled) return undefined;
    return () => {
      // Before the widget closes, so the bridge can tell the page where it was.
      postToParent({ type: 'OPEN_APP_SETTINGS' });
      setView('avatar');
    };
  }, [enabled, postToParent, setView]);
}
