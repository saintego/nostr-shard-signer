// Tells the page the widget's size (RESIZE) when the view changes.
import { useEffect } from 'react';
import type { PostToParent } from './hookTypes';
import type { ViewName } from './types';

// Height of the iframe while the error card shows: enough for the message
// without covering a phone screen like the full modal height would.
const ERROR_CARD_HEIGHT = 260;

/** `sheetShown`: a sheet over 'login' stays modal-sized (#124). */
export function useViewSize(
  view: ViewName,
  errorCollapsed: boolean,
  sheetShown: boolean,
  postToParent: PostToParent
) {
  useEffect(() => {
    if (view === 'loading' || view === 'working') return; // keep the size (#212)
    if (view === 'error') {
      postToParent(
        errorCollapsed
          ? { type: 'RESIZE', state: 'button' }
          : { type: 'RESIZE', state: 'modal', height: ERROR_CARD_HEIGHT }
      );
      return;
    }
    const resizeState =
      (view === 'login' && !sheetShown) || view === 'signing-in'
        ? 'button'
        : view === 'avatar'
          ? 'avatar'
          : 'modal';
    postToParent({ type: 'RESIZE', state: resizeState });
  }, [view, errorCollapsed, postToParent, sheetShown]);
}
