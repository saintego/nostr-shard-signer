// Tells the page the widget's size (RESIZE) when the view changes.
import { useEffect } from 'react';
import type { PostToParent } from './hookTypes';
import type { ViewName } from './types';

// Height of the iframe while the error card shows: enough for the message
// without covering a phone screen like the full modal height would.
const ERROR_CARD_HEIGHT = 260;
// The notice that the extension isn't answering (#327), in the button's or avatar's place.
const NOTICE_HEIGHT = 360;

interface Shown {
  readonly errorCollapsed: boolean;
  /** A sheet over 'login' stays modal-sized (#124). */
  readonly sheet: boolean;
  /** The notice that the extension isn't answering (#327). */
  readonly notice: boolean;
}

/** The size for a view; null keeps the one it has. */
function sizeFor(view: ViewName, shown: Shown) {
  if (view === 'loading' || view === 'working') return null; // (#212)
  if (shown.notice) return { state: 'modal', height: NOTICE_HEIGHT };
  if (view === 'error')
    return shown.errorCollapsed
      ? { state: 'button' }
      : { state: 'modal', height: ERROR_CARD_HEIGHT };
  if ((view === 'login' && !shown.sheet) || view === 'signing-in') return { state: 'button' };
  return { state: view === 'avatar' ? 'avatar' : 'modal' };
}

export function useViewSize(view: ViewName, shown: Shown, postToParent: PostToParent) {
  const { errorCollapsed, sheet, notice } = shown;
  useEffect(() => {
    const size = sizeFor(view, { errorCollapsed, sheet, notice });
    if (size) postToParent({ type: 'RESIZE', ...size });
  }, [view, errorCollapsed, postToParent, sheet, notice]);
}
