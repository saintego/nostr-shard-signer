// The Evolustr Signer API (src/lib/evolustr.ts): one signer per signed-in user,
// its prompts, and its settings.
import { type RefObject, useCallback, useEffect, useRef, useState } from 'react';
import { finalizeEvent } from 'nostr-tools/pure';
import type { EvolustrStatus } from './components/EvolustrSettings';
import type { PostToParent, SecretKeyRef } from './hookTypes';
import {
  type Custody,
  createHostSigner,
  type EvolustrSigner,
  loadCustody,
  type SignerPasskeys,
  saveCustody,
  signerPasskeys,
  signThroughBridge,
} from './lib/evolustr';
import { confirmWithUser, selfCaller, type SyncGrant } from './lib/evolustrConfirm';
import { explainRelayError, unansweredRelays } from './lib/evolustrRelays';
import type { GestureReason } from './lib/passkeyRules';
import type { EvolustrAnswer, EvolustrPrompt, KeyInfo, ViewName } from './types';
import { useSyncedApps } from './useSyncedApps';

interface Deps {
  readonly keyInfo: KeyInfo | null;
  /** Set when the user signs with an extension or bunker. */
  readonly wnjPubkey: string | null;
  readonly publishRelays: string[];
  readonly shared: boolean;
  readonly view: ViewName;
  readonly privateKeyRef: SecretKeyRef;
  readonly passkeysRef: RefObject<SignerPasskeys | null>;
  readonly afterConfirmViewRef: RefObject<ViewName>;
  readonly askEvolustr: (prompt: EvolustrPrompt) => Promise<EvolustrAnswer>;
  readonly postToParent: PostToParent;
  /** This site's Sync group (#241, #272). */
  readonly syncRef?: RefObject<SyncGrant | null>;
}

export function useEvolustr({
  keyInfo,
  wnjPubkey,
  publishRelays,
  shared,
  view,
  privateKeyRef,
  passkeysRef,
  afterConfirmViewRef,
  askEvolustr,
  postToParent,
  syncRef,
}: Deps) {
  const evolustrRef = useRef<EvolustrSigner | null>(null);
  // Requests that arrived right after sign-in, before the signer was created.
  const evolustrWaitersRef = useRef<((s: EvolustrSigner | null) => void)[]>([]);
  const custodyRef = useRef<Custody | null>(null);
  // Set by a step that already has the user's OK for a passkey enrollment.
  const enrollConsentRef = useRef(false);
  const [evolustrStatus, setEvolustrStatus] = useState<EvolustrStatus | null>(null);
  const [evolustrBusy, setEvolustrBusy] = useState(false);
  const [evolustrMsg, setEvolustrMsg] = useState('');
  const allowedApps = useSyncedApps({
    pubkey: keyInfo?.publicKeyHex ?? null,
    synced: !!wnjPubkey,
    evolustr: () => evolustrRef.current,
  }); // #88
  const allowedAppsRef = useRef(allowedApps);
  allowedAppsRef.current = allowedApps; // for the effects below

  // Forget the unlocked master key on this device (logout).
  const lockEvolustr = useCallback(() => {
    const evolustr = evolustrRef.current;
    evolustrRef.current = null;
    setEvolustrStatus(null);
    void evolustr?.lock();
  }, []);

  // The bridge forwards Evolustr calls as soon as this iframe reports the
  // session, which can be before the effect below has created the signer.
  const waitForEvolustr = useCallback(
    () =>
      new Promise<EvolustrSigner | null>((resolve) => {
        const timer = setTimeout(() => {
          evolustrWaitersRef.current = evolustrWaitersRef.current.filter((w) => w !== waiter);
          resolve(null);
        }, 3000);
        const waiter = (s: EvolustrSigner | null) => {
          clearTimeout(timer);
          resolve(s);
        };
        evolustrWaitersRef.current.push(waiter);
      }),
    []
  );

  // ── Evolustr signer: one per signed-in user ──────────────────────────────
  const evolustrPubkey = keyInfo?.publicKeyHex ?? null;
  const holdsNsec = !!evolustrPubkey && !wnjPubkey;
  const publishRelaysKey = publishRelays.join(' ');
  useEffect(() => {
    if (!evolustrPubkey) return;
    const pubkey = evolustrPubkey;
    const oauth = holdsNsec;
    custodyRef.current = oauth ? loadCustody(pubkey) : 'passkey';
    const askGesture = async (reason: GestureReason | 'unlock' | 'enrollPasskey') => {
      if ((await askEvolustr({ kind: 'gesture', reason })) === 'deny') throw new Error('Cancelled');
    };
    const passkeys = signerPasskeys('Nostr Shard Signer', askGesture);
    passkeysRef.current = passkeys;

    const evolustr: EvolustrSigner = createHostSigner({
      pubkey,
      relays: publishRelaysKey.split(' ').filter(Boolean),
      getSecretKey: oauth ? () => privateKeyRef.current : null,
      sign: oauth
        ? async (event) => {
            const sk = privateKeyRef.current;
            if (!sk) throw new Error('Not authenticated');
            return finalizeEvent({ ...event, tags: event.tags.map((t) => [...t]) }, sk);
          }
        : signThroughBridge(postToParent, pubkey),
      custody: () => custodyRef.current,
      passkeys: passkeys.passkeys,
      confirm: confirmWithUser({
        pubkey,
        holdsNsec: oauth,
        shared,
        custodyRef,
        enrollConsentRef,
        signer: () => evolustr,
        ask: askEvolustr,
        // Also syncs, M being unlocked now (#88).
        onAllowed: (appId) => void allowedAppsRef.current.allow(appId),
        ...(syncRef ? { sync: syncRef } : {}),
      }),
      requestGesture: askGesture,
    });
    evolustrRef.current = evolustr;
    void allowedAppsRef.current.sync(); // M may be unlocked already (#88)
    for (const w of evolustrWaitersRef.current.splice(0)) w(evolustr);
    return () => {
      if (evolustrRef.current === evolustr) evolustrRef.current = null;
    };
  }, [
    evolustrPubkey,
    holdsNsec,
    publishRelaysKey,
    askEvolustr,
    postToParent,
    shared,
    privateKeyRef,
    passkeysRef,
    syncRef,
  ]);

  // Status for the settings: read when they open.
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-read when the identity changes too (evolustrPubkey), selfCaller is constant
  useEffect(() => {
    if (view !== 'profile') return;
    const evolustr = evolustrRef.current;
    if (!evolustr) return;
    let stale = false;
    evolustr.capabilities(selfCaller).then((r) => {
      if (stale || !r.ok) return;
      const c = r.value;
      setEvolustrStatus({
        setUp: c.ready || c.signerPasskey || c.nsecProtected,
        nsecProtected: c.nsecProtected,
        signerPasskey: c.signerPasskey,
        nsecExposed: c.nsecExposed,
      });
    });
    return () => {
      stale = true;
    };
  }, [view, evolustrPubkey]);

  const handleForgetApp = useCallback(
    (appId: string) => void allowedApps.forget(appId),
    [allowedApps]
  );

  // "Add a passkey" in the settings (#66: it doesn't take the login's access away).
  const handleEvolustrPasskey = useCallback(async () => {
    const evolustr = evolustrRef.current;
    if (!evolustr || !keyInfo) return;
    const pubkey = keyInfo.publicKeyHex;
    const oauth = !wnjPubkey;
    const before = custodyRef.current;
    setEvolustrBusy(true);
    setEvolustrMsg('');
    afterConfirmViewRef.current = 'profile';
    // OAuth: from now on M is protected by passkeys only; the sk wrap is
    // dropped when the passkey is added.
    custodyRef.current = 'passkey';
    enrollConsentRef.current = true;
    try {
      const r = await evolustr.enrollPasskey();
      // The relays that didn't answer travel with it (evolustr #70).
      if (!r.ok)
        throw Object.assign(new Error(r.error.message), { relays: unansweredRelays(r.error) });
      if (oauth) saveCustody(pubkey, 'passkey');
      setEvolustrMsg('Passkey added ✓');
      const caps = await evolustr.capabilities(selfCaller);
      if (caps.ok)
        setEvolustrStatus({
          setUp: true,
          nsecProtected: caps.value.nsecProtected,
          signerPasskey: caps.value.signerPasskey,
          nsecExposed: caps.value.nsecExposed,
        });
    } catch (e) {
      custodyRef.current = before;
      // Names the relays that keep refusing, when they blocked it (#177).
      setEvolustrMsg(
        `Error: ${await explainRelayError(
          (e as Error).message,
          publishRelays,
          document.documentElement.lang,
          undefined,
          unansweredRelays(e)
        )}`
      );
    } finally {
      enrollConsentRef.current = false;
      afterConfirmViewRef.current = 'avatar';
      setEvolustrBusy(false);
    }
  }, [keyInfo, wnjPubkey, publishRelays, afterConfirmViewRef]);

  return {
    evolustrRef,
    waitForEvolustr,
    lockEvolustr,
    status: evolustrStatus,
    apps: allowedApps.apps,
    custody: custodyRef.current,
    busy: evolustrBusy,
    message: evolustrMsg,
    handleForgetApp,
    handleEvolustrPasskey,
  };
}
