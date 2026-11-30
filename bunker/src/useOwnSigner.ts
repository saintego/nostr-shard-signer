// "Use my own signer" (#72, part 1) in the widget: the link under Web3Auth's
// panel opens a form for the address, and the page's bridge switches to it.
// In the user's own signer (the bridge passes ownSigner=1, lib/ownSigner.ts), the same link
// goes back to the site's signer.
import { createElement, useCallback, useEffect, useState } from 'react';
import { SheetHeight } from './components/InlineSignInViews';
import { ownSignerMessages } from './components/OwnSignerMessages';
import { OwnSignerView } from './components/OwnSignerView';
import { signerAddress } from './lib/ownSigner';
import { useMessages } from './lib/useMessages';

type ParentMessage =
  | { type: 'USE_SIGNER'; url: string | null }
  | { type: 'RESIZE'; state: 'modal'; height: number };

interface Deps {
  /** This signer is the user's own, chosen on this site. */
  ownSigner: boolean;
  parentOrigin: string;
  view: string;
  postToParent: (msg: ParentMessage) => void;
  /** Closes Web3Auth's panel; the widget then returns to its button ('login'). */
  closePanels: () => void;
}

const host = (origin: string) => {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
};

export function useOwnSigner({ ownSigner, parentOrigin, view, postToParent, closePanels }: Deps) {
  const m = useMessages(ownSignerMessages);
  // Asked while Web3Auth's panel was open: the form waits until the widget is
  // back at its button, so the panel's closing doesn't resize it afterwards.
  const [pending, setPending] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (pending && view === 'login') {
      setPending(false);
      setOpen(true);
    }
  }, [pending, view]);

  /** The link under the panel. */
  const choose = useCallback(() => {
    closePanels();
    if (ownSigner) postToParent({ type: 'USE_SIGNER', url: null });
    else setPending(true);
  }, [closePanels, ownSigner, postToParent]);

  const fit = useCallback(
    (height: number) => postToParent({ type: 'RESIZE', state: 'modal', height }),
    [postToParent]
  );

  const sheet = open
    ? createElement(
        SheetHeight.Provider,
        { value: fit },
        createElement(OwnSignerView, {
          site: host(parentOrigin),
          current: signerAddress(location.href),
          onUse: (url: string) => postToParent({ type: 'USE_SIGNER', url }),
          onCancel: () => setOpen(false),
        })
      )
    : null;

  /** The link under the sign-in panel. */
  const link = { label: ownSigner ? m.backLink : m.link, onClick: choose };

  return { link, sheet };
}
