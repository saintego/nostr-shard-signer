// Own-clientId sign-in (#202): the sign-in account's name and picture were
// only shown, never published. Like shared sign-in's new account (D15), the
// widget offers to publish them once per identity, when the relays confirm it
// has no profile yet.

import { createElement, useCallback, useRef, useState } from 'react';
import { Sheet, SheetHeight } from './components/InlineSignInViews';
import { NewAccountView } from './components/NewAccountView';
import type { NewProfile } from './lib/globalAccount';
import { publishProfile } from './lib/nostr';
import { profileToOffer } from './lib/profileOffer';
import { profileRelays } from './lib/profileRead';
import { queryRelays, SIGNER_RELAYS } from './lib/relayPublish';

type ParentMessage = { type: 'RESIZE'; state: 'modal' | 'avatar'; height?: number };

interface Deps {
  readonly postToParent: (msg: ParentMessage) => void;
  readonly publishRelays: readonly string[];
  /** The signed-in identity's key, or null once signed out. */
  readonly secretKey: () => Uint8Array | null;
  readonly onPublished: (profile: NewProfile) => void;
}

const askedKey = (pubkey: string) => `nostr_signer_profile_offered:${pubkey}`;
const wasAsked = (pubkey: string) => {
  try {
    return localStorage.getItem(askedKey(pubkey)) !== null;
  } catch {
    return true; // no storage: don't ask at every sign-in
  }
};
const markAsked = (pubkey: string) => {
  try {
    localStorage.setItem(askedKey(pubkey), '1');
  } catch {
    // asked again next time
  }
};

export function useProfileOffer({ postToParent, publishRelays, secretKey, onPublished }: Deps) {
  const [offer, setOffer] = useState<{ pubkey: string; profile: NewProfile } | null>(null);
  const [busy, setBusy] = useState(false);
  // The identity the last check is for: a switch or sign-out meanwhile drops it.
  const checking = useRef<string | null>(null);

  /** After a sign-in that found no profile: ask, if the relays confirm there's none. */
  const check = useCallback(
    async (pubkey: string, profile: { name?: string; picture?: string } | undefined) => {
      if (!profile?.name && !profile?.picture) return; // nothing to offer: no relay query
      if (wasAsked(pubkey)) return;
      checking.current = pubkey;
      // Counted answers on every relay (#153, #176): silence isn't "no profile".
      const relays = [...new Set([...publishRelays, ...SIGNER_RELAYS])];
      const found = await queryRelays({ kinds: [0], authors: [pubkey] }, relays, { all: true });
      const offered = profileToOffer(profile, wasAsked(pubkey), found);
      if (!offered || checking.current !== pubkey) return;
      setOffer({ pubkey, profile: offered });
      postToParent({ type: 'RESIZE', state: 'modal' });
    },
    [publishRelays, postToParent]
  );

  // The widget's sheet (#204): padding, and the widget as tall as its content.
  const fit = useCallback(
    (height: number) => postToParent({ type: 'RESIZE', state: 'modal', height }),
    [postToParent]
  );
  const step = offer
    ? createElement(NewAccountView, {
        profile: offer.profile,
        busy,
        onContinue: (use: boolean) => {
          const { pubkey, profile } = offer;
          const key = secretKey();
          setBusy(true);
          void (async () => {
            try {
              if (use && key) {
                // The identity's own write relays too (#170).
                await publishProfile(profile, key, await profileRelays(pubkey, publishRelays));
                onPublished(profile);
              }
            } catch {
              // Not published: the Profile tab still has Save to relays.
            } finally {
              markAsked(pubkey);
              setBusy(false);
              setOffer(null);
              postToParent({ type: 'RESIZE', state: 'avatar' });
            }
          })();
        },
      })
    : null;
  const view =
    step && createElement(SheetHeight.Provider, { value: fit }, createElement(Sheet, null, step));

  /** Signed out or switched: the offer belonged to that identity. */
  const clear = useCallback(() => {
    checking.current = null;
    setOffer(null);
  }, []);

  return { check, view, clear };
}
