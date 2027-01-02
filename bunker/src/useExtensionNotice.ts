// The page's browser extension hasn't answered for a while (#327): the bridge
// says so (EXTENSION_QUIET), and the widget offers to wait or to sign in
// another way. The bridge then reloads the page without the extension.
import { createElement, type ReactNode, useEffect, useState } from 'react';
import { ExtensionNotice } from './components/ExtensionNotice';
import type { PostToParent } from './hookTypes';
import { saveExternalChoice } from './lib/externalAccount';
import { isFromPage } from './lib/origin';
import type { ViewName } from './types';

/** Views it may take the place of: never a question, the panel or a sign-in under way. */
const QUIET_VIEWS = new Set<ViewName>(['avatar', 'login']);

/** The notice, or null while there is nothing to say. */
export function useExtensionNotice(
  parentOrigin: string,
  view: ViewName,
  /** Something else is shown in the avatar's or button's place. */
  occupied: boolean,
  postToParent: PostToParent
): ReactNode {
  const [quiet, setQuiet] = useState(false);

  useEffect(() => {
    const listener = (event: MessageEvent) => {
      if (isFromPage(event, parentOrigin) && event.data.type === 'EXTENSION_QUIET')
        setQuiet(event.data.quiet === true);
    };
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, [parentOrigin]);

  if (!quiet || occupied || !QUIET_VIEWS.has(view)) return null;
  return createElement(ExtensionNotice, {
    site: new URL(parentOrigin).host,
    onWait: () => {
      setQuiet(false);
      postToParent({ type: 'KEEP_WAITING' });
    },
    onSignInAnotherWay: () => {
      saveExternalChoice(parentOrigin, null); // as a log out of it does
      postToParent({ type: 'SKIP_EXTENSION' });
    },
  });
}
