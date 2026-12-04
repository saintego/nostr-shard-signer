import { useState, useEffect, useRef, useCallback } from 'react';
import type { Web3Auth } from '@web3auth/modal';

import type { Provider } from './lib/popupLogin';
import type { ViewName, UserProfile, KeyInfo, PendingConfirmation, EvolustrPrompt, EvolustrAnswer } from './types';
import { validateEmbedding, isLocalhostOrigin, isNestedFrame } from './lib/origin';
import { openConfirmPopup, askInPopup } from './lib/confirmPopup';
import { bytesToHex } from './lib/hex';
import { ReviewInPopupView } from './components/ReviewInPopupView';
import { checkAuthorization } from './lib/registry';
import type { Authorization } from './lib/registry';
import { fetchAllowlist, isAllowlisted } from './lib/allowlist';
import { sharedClientIdFor, wantsSharedSignIn } from './lib/shared';
import { isBlockedBySignedList, signOutOnThisSite } from './lib/sharedSignIn';
import { acceptedWnjPubkey } from './lib/wnjSession';
import { safariNoticeDue } from './lib/safariNotice';
import { initWeb3Auth, extractKey, getProvider } from './lib/web3auth';
import { useOwnSigner } from './useOwnSigner';
import { explainRelayError } from './lib/evolustrRelays';
import { useSharedSignIn } from './useSharedSignIn';
import { useSyncedApps } from './useSyncedApps';
import { useSignerTab } from './useSignerTab';
import type { GestureReason } from './lib/passkeyRules';
import type { KeyMaterial } from './lib/web3auth';
import { publishProfile, DEFAULT_PUBLISH_RELAYS, DEFAULT_REGISTRY_RELAYS } from './lib/nostr';
import { profileRelays, readProfile } from './lib/profileRead';
import { useProfileOffer } from './useProfileOffer';
import { processRpc } from './lib/crypto';
import { decideRequest, isMarkedUsedElsewhere, refusalMessage } from './lib/trustCheck'; // the trust rule (#85)
import { loadAutoApproveKinds, needsTopLevelPrompt, saveAutoApproveKinds } from './lib/approval';
import { approveHead, chatRequest } from './lib/chatAccess'; // #252
import { countSignedEvent, shouldAskForBackup, snoozeBackupPrompt, encryptKeyBackup, recordBackup, syncBackupMarker } from './lib/backup';
import type { BackupMethod } from './lib/backup';
import { npubEncode } from 'nostr-tools/nip19';
import { finalizeEvent } from 'nostr-tools/pure';
import {
    answerEvolustr, createHostSigner, isEvolustrMethod, signerPasskeys, signThroughBridge,
    loadCustody, saveCustody, loadAllowedApps,
} from './lib/evolustr';
import type { Custody, EvolustrSigner, ConfirmRequest, SignerPasskeys } from './lib/evolustr';

import { LoadingOverlay } from './components/LoadingOverlay';
import { ErrorBanner } from './components/ErrorBanner';
import { LoginView } from './components/LoginView';
import type { GlobalLogin, Intent } from './lib/siteAccount';
import { useSiteAccount } from './useSiteAccount'; // own-clientId sites (#83)
import { NostrSignerCard } from './components/NostrSignerCard';
import { AvatarView } from './components/AvatarView';
import { ConfirmView } from './components/ConfirmView';
import { ProfileModal } from './components/ProfileModal';
import { KeyExportView } from './components/KeyExportView';
import { EvolustrPromptView } from './components/EvolustrPromptView';
import { EvolustrSettings } from './components/EvolustrSettings';
import type { EvolustrStatus } from './components/EvolustrSettings';

// The registry is fixed when the signer is built (VITE_ROOT_PUBKEY_HEX,
// VITE_REGISTRY_RELAYS), never by the embedding page: a page that could pick
// the root key could sign its own registry entry for any clientId (#59).
const ROOT_PUBKEY_HEX = (import.meta.env.VITE_ROOT_PUBKEY_HEX ?? '').trim().toLowerCase();
const ROOT_PUBKEY_VALID = /^[0-9a-f]{64}$/.test(ROOT_PUBKEY_HEX);
const PINNED_REGISTRY_RELAYS = (import.meta.env.VITE_REGISTRY_RELAYS ?? '')
    .split(',').map(s => s.trim()).filter(Boolean);
const REGISTRY_RELAYS = PINNED_REGISTRY_RELAYS.length ? PINNED_REGISTRY_RELAYS : DEFAULT_REGISTRY_RELAYS;
const DEFAULT_AVATAR = 'https://robohash.org/nostr?set=set4&size=48x48';
// Height of the iframe while the error card shows: enough for the message
// without covering a phone screen like the full modal height would.
const ERROR_CARD_HEIGHT = 260;
// postMessage protocol versions this signer speaks with nostr-bridge.js (see
// PROTOCOL_VERSION there). Keep old versions here while hosted bridges that
// send them may still be cached or pinned.
const SUPPORTED_PROTOCOLS = [1];
// Confirmations waiting for the user beyond this many are refused, so a buggy
// or hostile page can't bury the user in prompts.
const MAX_QUEUED_CONFIRMATIONS = 20;

interface AppProps {
    parentOrigin: string;
    urlParams: {
        clientId: string;
        nostrSigner: 'bunker' | 'extension' | null;
        protocol: number;
        poweredBy: boolean;
        nostrOnly: boolean; returning?: boolean; provider?: Provider; ownSigner?: boolean; // the page remembers a sign-in here ("Sign in again", #149)
        globalLogin: GlobalLogin; signInUi?: 'buttons'; // own buttons, not Web3Auth's panel (#113)
    };
}

/** The signer itself, as the caller for status checks from the settings. */
const selfCaller = { identity: 'verified' as const, origin: location.origin };

export function App({ parentOrigin, urlParams }: AppProps) {
    const { nostrSigner, protocol, poweredBy, nostrOnly } = urlParams;
    // Shared mode: no clientId from the page, so the signer's own project is
    // used (src/lib/shared.ts). Nostr-only pages get no Web3Auth at all.
    const sharedClientId = sharedClientIdFor(urlParams.clientId, nostrOnly, parentOrigin);
    // On the built-in block list: the page would get shared sign-in otherwise (#65).
    const blockedBuiltIn = !sharedClientId && wantsSharedSignIn(urlParams.clientId, nostrOnly);
    const shared = !!sharedClientId;
    const clientId = shared ? sharedClientId : nostrOnly ? '' : urlParams.clientId;
    // Sensitive prompts in a popup the page can't cover (#62): in shared mode any
    // site may embed the signer; self-hosters can turn it on everywhere.
    const popupPrompts = shared || import.meta.env.VITE_POPUP_CONFIRM === 'always';
    const [popupError, setPopupError] = useState('');

    // ── View routing ──────────────────────────────────────────────────────────
    const [view, setView] = useState<ViewName>('loading');
    const [error, setError] = useState<{ msg: string; detail: string } | null>(null);
    // The error card is modal-sized; collapsed, it shrinks to a button-sized pill
    // so it no longer covers the host page (most of the screen on a phone).
    const [errorCollapsed, setErrorCollapsed] = useState(false);
    // Set when Web3Auth setup failed but a Nostr signer (window.nostr.js or an
    // extension) is on the page: the Sign in button then opens that signer.
    const [setupError, setSetupError] = useState<string | null>(null);

    // ── Crypto material (private key in ref, display-safe in state) ───────────
    const privateKeyRef = useRef<Uint8Array | null>(null);
    const [keyInfo, setKeyInfo] = useState<KeyInfo | null>(null);
    const web3authRef = useRef<Web3Auth | null>(null);
    // The Sign in button shows on the registry's provisional answer; anything
    // that exposes the key (login, restored session) waits for this final one.
    const authFinalRef = useRef<Promise<boolean>>(Promise.resolve(false));

    // ── Profile and settings (persisted in localStorage) ──────────────────────
    const [userProfile, setUserProfile] = useState<UserProfile>({});
    const [profileLoading, setProfileLoading] = useState(false); // read from the relays after sign-in
    const [publishRelays, setPublishRelays] = useState<string[]>(() => {
        try {
            const s = localStorage.getItem('nostr_signer_relays');
            return s ? (JSON.parse(s) as string[]) : DEFAULT_PUBLISH_RELAYS;
        } catch (_) { return DEFAULT_PUBLISH_RELAYS; }
    });
    // Per host site: the user may trust one site more than another.
    const [autoApproveKinds, setAutoApproveKinds] = useState<Set<number>>(() => loadAutoApproveKinds(parentOrigin));

    // OAuth users who haven't backed up their key yet are asked to (#37).
    const [backupAsk, setBackupAsk] = useState(false);

    // ── Pending signing confirmations ─────────────────────────────────────────
    // Requests that need the user's OK wait in a queue and are shown one at a
    // time; the head of the queue is the one on screen.
    const [pendingConf, setPendingConf] = useState<PendingConfirmation | null>(null);
    const confQueueRef = useRef<(PendingConfirmation & {
        resolve: (answer?: EvolustrAnswer) => void;
        reject: (e: Error) => void;
    })[]>([]);
    // Where to go back to once the queue is empty (the settings, when a passkey
    // step started there).
    const afterConfirmViewRef = useRef<ViewName>('avatar');
    const promptSeqRef = useRef(0);

    // ── Evolustr Signer API (src/lib/evolustr.ts) ─────────────────────────────
    const evolustrRef = useRef<EvolustrSigner | null>(null);
    // Requests that arrived right after sign-in, before the signer was created.
    const evolustrWaitersRef = useRef<((s: EvolustrSigner | null) => void)[]>([]);
    const passkeysRef = useRef<SignerPasskeys | null>(null);
    const custodyRef = useRef<Custody | null>(null);
    // Set by a step that already has the user's OK for a passkey enrollment.
    const enrollConsentRef = useRef(false);
    const [evolustrStatus, setEvolustrStatus] = useState<EvolustrStatus | null>(null);
    const [evolustrBusy, setEvolustrBusy] = useState(false);
    const [evolustrMsg, setEvolustrMsg] = useState('');
    // ── WNJ profile mode: set when bridge sends WNJ_SESSION ───────────────────────
    const [wnjPubkey, setWnjPubkey] = useState<string | null>(null);
    const allowedApps = useSyncedApps({ pubkey: keyInfo?.publicKeyHex ?? null, synced: !!wnjPubkey, evolustr: () => evolustrRef.current }); // #88
    const allowedAppsRef = useRef(allowedApps); allowedAppsRef.current = allowedApps; // for the effects below

    // ── Helpers ───────────────────────────────────────────────────────────────

    const postToParent = useCallback(
        (msg: Record<string, unknown>) => {
            if (!parentOrigin) return;
            window.parent.postMessage(msg, parentOrigin);
        },
        [parentOrigin],
    );

    // code is also posted to the parent as SIGNER_ERROR, so nostr-bridge.js can
    // log it with a fix hint in the host page's console (where developers look).
    const showError = useCallback((msg: string, detail = '', code = 'SIGNER_ERROR') => {
        setError({ msg, detail });
        setErrorCollapsed(false);
        setView('error');
        postToParent({ type: 'SIGNER_ERROR', code, message: detail ? `${msg}: ${detail}` : msg });
    }, [postToParent]);

    // Non-fatal setup problems, logged in the host page's console by nostr-bridge.js.
    const warnParent = useCallback((code: string, message: string) => {
        console.warn('[signer]', code, message);
        postToParent({ type: 'SIGNER_WARNING', code, message });
    }, [postToParent]);

    // Setup failures (unregistered domain, Web3Auth init) only rule out Web3Auth
    // sign-in. With a Nostr signer on the page, keep the Sign in button and route
    // it there instead of blocking the widget with the error card.
    const failSetup = useCallback((msg: string, detail: string, code: string) => {
        if (!nostrSigner) {
            showError(msg, detail, code);
            return;
        }
        const message = detail ? `${msg}: ${detail}` : msg;
        setSetupError(message);
        postToParent({ type: 'SIGNER_ERROR', code, message });
        // A WNJ_SESSION may already have switched the view to the avatar.
        setView(v => (v === 'loading' || v === 'connecting' || v === 'signing-in' ? 'login' : v));
        postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    }, [nostrSigner, showError, postToParent]);

    // After login succeeds, populate key state and fetch the Nostr profile.
    // w3aProfile carries the OAuth provider's name + picture (e.g. from Google),
    // offered for publishing when the identity has no profile yet (#202, #204).
    // Own-clientId sign-in: publish the sign-in name and picture? (#202)
    const profileOffer = useProfileOffer({ postToParent, publishRelays, secretKey: () => privateKeyRef.current, onPublished: p => setUserProfile(p) });
    const { check: checkProfileOffer, clear: clearProfileOffer } = profileOffer;
    const onLoginSuccess = useCallback(async (km: KeyMaterial, w3aProfile?: { name?: string; picture?: string }) => {
        privateKeyRef.current = km.privateKeyBytes;
        setKeyInfo({ publicKeyHex: km.publicKeyHex, nsecStr: km.nsecStr, npubStr: km.npubStr });
        postToParent({ type: 'AUTH_SUCCESS', pubkey: km.publicKeyHex });
        setView('avatar'); // now, not after the profile: a late reset would close a panel the user opened
        setBackupAsk(shouldAskForBackup(km.publicKeyHex));
        // A backup made on another site or device counts here too.
        syncBackupMarker(km.privateKeyBytes, km.publicKeyHex, publishRelays)
            .then(found => { if (found) setBackupAsk(false); });

        setUserProfile({}); // not the previous identity's while this one's loads (#84)
        setProfileLoading(true);
        const profile = await readProfile(km.publicKeyHex, publishRelays).finally(() => setProfileLoading(false));
        // Only what's published (#204): the sign-in name and picture are offered
        // for publishing below, not shown as if they were the profile.
        setUserProfile(profile ?? {}); // another identity's profile must not stay (#84)
        clearProfileOffer();
        if (!profile) void checkProfileOffer(km.publicKeyHex, w3aProfile);
    }, [postToParent, publishRelays, clearProfileOffer, checkProfileOffer]);  // publish relays, not the registry relays
    // Shared sign-in (#80): the widget's cache, or the global sign-in popup.
    const signerTab = useSignerTab(parentOrigin); // the signer in its own tab (#90)
    const sharedSignIn = useSharedSignIn({ parentOrigin, nostrSigner, poweredBy, onSignedIn: onLoginSuccess, setView, postToParent, onError: showError, onSignOut: () => bridgeActionsRef.current.logout(), publishRelays, onBackedUp: () => setBackupAsk(false), signInUi: urlParams.signInUi, provider: urlParams.provider });
    const ownSignerFlow = useOwnSigner({ ownSigner: !!urlParams.ownSigner, parentOrigin, view, postToParent, closePanels: () => { web3authRef.current?.loginModal?.closeModal(); sharedSignIn.closePanel(); } }); // #72
    const siteAccount = useSiteAccount({ parentOrigin, globalLogin: urlParams.globalLogin, global: sharedSignIn, onSiteOnly: onLoginSuccess, onCancel: () => { setView('login'); postToParent({ type: 'RESIZE', state: 'button' }); }, postToParent, onBackupNeeded: () => setBackupAsk(true) });

    const showNextConfirmation = useCallback(() => {
        const queue = confQueueRef.current;
        if (queue.length === 0) {
            setPendingConf(null);
            setView(v => (v === 'confirm' ? afterConfirmViewRef.current : v));
            return;
        }
        promptSeqRef.current += 1;
        setPopupError('');
        setPendingConf({ method: queue[0].method, params: queue[0].params, evolustr: queue[0].evolustr, chat: queue[0].chat, waiting: queue.length - 1, seq: promptSeqRef.current });
        setView('confirm');
    }, []);

    // The session ended: answer every waiting request instead of leaving it hanging.
    const rejectAllConfirmations = useCallback((reason: string) => {
        const queue = confQueueRef.current.splice(0);
        for (const item of queue) item.reject(new Error(reason));
        setPendingConf(null);
    }, []);

    const noteSignedEvent = useCallback((pubkeyHex: string) => {
        countSignedEvent(pubkeyHex);
        setBackupAsk(shouldAskForBackup(pubkeyHex));
    }, []);

    // ── Evolustr Signer API ───────────────────────────────────────────────────

    // Shows an Evolustr prompt in the confirmation queue and waits for the answer.
    const askEvolustr = useCallback((prompt: EvolustrPrompt): Promise<EvolustrAnswer> => {
        if (confQueueRef.current.length >= MAX_QUEUED_CONFIRMATIONS)
            return Promise.reject(new Error('Too many confirmations are waiting for the user'));
        return new Promise<EvolustrAnswer>((resolve, reject) => {
            confQueueRef.current.push({
                method: 'evolustr', params: [], evolustr: prompt,
                resolve: answer => resolve(answer ?? 'allow'), reject,
            });
            if (confQueueRef.current.length === 1) showNextConfirmation();
            else setPendingConf(p => (p ? { ...p, waiting: confQueueRef.current.length - 1 } : p));
        });
    }, [showNextConfirmation]);

    // Forget the unlocked master key on this device (logout).
    const lockEvolustr = useCallback(() => {
        const evolustr = evolustrRef.current;
        evolustrRef.current = null;
        setEvolustrStatus(null);
        void evolustr?.lock();
    }, []);

    // The bridge forwards Evolustr calls as soon as this iframe reports the
    // session, which can be before the effect below has created the signer.
    const waitForEvolustr = useCallback(() => new Promise<EvolustrSigner | null>(resolve => {
        const timer = setTimeout(() => {
            evolustrWaitersRef.current = evolustrWaitersRef.current.filter(w => w !== waiter);
            resolve(null);
        }, 3000);
        const waiter = (s: EvolustrSigner | null) => { clearTimeout(timer); resolve(s); };
        evolustrWaitersRef.current.push(waiter);
    }), []);

    // (The signer's own caller for status checks: selfCaller, above the component.)

    // ── postMessage handler (use ref to always capture fresh state) ───────────
    const handleMessageRef = useRef<(event: MessageEvent) => void>(() => { });
    // NostrBridge.login()/logout() handlers; set during render below, since the
    // callbacks are defined after the message handler.
    const bridgeActionsRef = useRef<{ connect: () => void; logout: () => void }>({
        connect: () => { },
        logout: () => { },
    });
    // NostrBridge.login() arrived while still loading: open once the button shows.
    const pendingLoginRef = useRef(false);

    useEffect(() => {
        handleMessageRef.current = async (event: MessageEvent) => {
            if (!event.origin || event.origin === 'null') return;
            if (event.origin !== parentOrigin) return;
            if (event.source !== window.parent) return;

            // Guard against non-object payloads (null, primitives, etc.)
            if (!event.data || typeof event.data !== 'object') return;

            // ── WNJ control messages (no id/method) ────────────────────────────────
            if (event.data.type === 'WNJ_SESSION') {
                const pk = acceptedWnjPubkey(event.data, !!privateKeyRef.current); if (!pk) return; // #67
                setWnjPubkey(pk);
                setKeyInfo({ publicKeyHex: pk, nsecStr: '', npubStr: npubEncode(pk) });
                postToParent({ type: 'AUTH_STATE', loggedIn: true, pubkey: pk });
                setView('avatar');
                readProfile(pk, publishRelays)
                    .then(profile => { if (profile) setUserProfile(profile); })
                    .catch(() => { /* ignore */ });
                return;
            }

            // ── NostrBridge.login() / logout() ───────────────────────────────────
            if (event.data.type === 'OPEN_LOGIN') {
                if (view === 'login') bridgeActionsRef.current.connect();
                else if (view === 'loading') pendingLoginRef.current = true;
                return;
            }
            if (event.data.type === 'LOGOUT') {
                bridgeActionsRef.current.logout();
                return;
            }

            if (event.data.type === 'WNJ_DISCONNECT') {
                if (privateKeyRef.current) return; // #67: the signer's own session isn't the page's to end
                rejectAllConfirmations('Logged out'); lockEvolustr();
                setWnjPubkey(null); setBackupAsk(false);
                setKeyInfo(null);
                setUserProfile({});
                setView('login');
                postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
                return;
            }

            // Only requests have a method; THEME and EVOLUSTR_SIGN_RESULT have their own listeners.
            if (typeof event.data.method !== 'string') return;

            const { id, method, params = [] } = event.data as {
                id: string | number;
                method: string;
                params: string[];
            };

            const pk = privateKeyRef.current;
            const ki = keyInfo;

            // Evolustr Signer API: works with OAuth and with an extension or
            // bunker. The caller is event.origin, never anything in params.
            if (isEvolustrMethod(method)) {
                const evolustr = evolustrRef.current ?? await waitForEvolustr();
                return postToParent({ id, ...await answerEvolustr(evolustr, method, params, event.origin) });
            }

            if (!pk || !ki) {
                postToParent({ id, error: 'Not authenticated', result: null });
                return;
            }

            // The trust rule (#73 D13, #85): sign, ask, or refuse.
            const { decision, record } = await decideRequest(method, params, { autoApproveKinds, pubkey: ki.publicKeyHex, secretKey: pk, relays: publishRelays, origin: parentOrigin });
            if (decision.action === 'refuse') return postToParent({ id, result: null, error: refusalMessage(decision.reason) });
            if (decision.action === 'sign') {
                try {
                    const result = await processRpc(method, params, pk, ki.publicKeyHex);
                    postToParent({ id, result, error: null });
                    record?.(result);
                    if (method === 'sign_event') noteSignedEvent(ki.publicKeyHex);
                } catch (e) {
                    postToParent({ id, result: null, error: (e as Error).message });
                }
                return;
            }

            if (confQueueRef.current.length >= MAX_QUEUED_CONFIRMATIONS) {
                postToParent({ id, result: null, error: 'Too many confirmations are waiting for the user' });
                return;
            }

            // Queue the confirmation and wait for the user's answer; always reply
            // to the parent, even if the user rejects. The bridge stops its RPC
            // timeout on CONFIRM_PENDING: the user may take a while to decide.
            postToParent({ type: 'CONFIRM_PENDING', requestId: id });
            try {
                await new Promise<void>((resolve, reject) => {
                    confQueueRef.current.push({ method, params, chat: chatRequest(method, params, pk, ki.publicKeyHex, popupPrompts || isMarkedUsedElsewhere(ki.publicKeyHex)), resolve: () => resolve(), reject });
                    if (confQueueRef.current.length === 1) showNextConfirmation();
                    else setPendingConf(p => (p ? { ...p, waiting: confQueueRef.current.length - 1 } : p));
                });
                const rpcResult = await processRpc(method, params, pk, ki.publicKeyHex);
                postToParent({ id, result: rpcResult, error: null });
                record?.(rpcResult);
                if (method === 'sign_event') noteSignedEvent(ki.publicKeyHex);
            } catch (e) {
                postToParent({ id, result: null, error: (e as Error).message });
            }
        };
    }, [parentOrigin, keyInfo, autoApproveKinds, postToParent, publishRelays, popupPrompts, view, showNextConfirmation, rejectAllConfirmations, noteSignedEvent, lockEvolustr, waitForEvolustr]);

    useEffect(() => {
        const listener = (event: MessageEvent) => handleMessageRef.current(event);
        window.addEventListener('message', listener);
        return () => window.removeEventListener('message', listener);
    }, []);

    // ── Evolustr signer: one per signed-in user ──────────────────────────────
    const evolustrPubkey = keyInfo?.publicKeyHex ?? null;
    const holdsNsec = !!evolustrPubkey && !wnjPubkey;
    const publishRelaysKey = publishRelays.join(' ');
    useEffect(() => {
        if (!evolustrPubkey) return;
        const pubkey = evolustrPubkey;
        const oauth = holdsNsec;
        custodyRef.current = oauth ? loadCustody(pubkey) : 'passkey';
        const askGesture = async (reason: GestureReason | 'unlock' | 'enrollPasskey') => { if ((await askEvolustr({ kind: 'gesture', reason })) === 'deny') throw new Error('Cancelled'); };
        const passkeys = signerPasskeys('Nostr Shard Signer', askGesture);
        passkeysRef.current = passkeys;

        let evolustr: EvolustrSigner;
        const setCustody = (c: Custody) => {
            custodyRef.current = c;
            if (oauth) saveCustody(pubkey, c);
        };
        const enroll = async () => {
            enrollConsentRef.current = true;
            try {
                const r = await evolustr.enrollPasskey();
                if (!r.ok) throw new Error(r.error.message);
            } finally {
                enrollConsentRef.current = false;
            }
        };

        const confirm = async (req: ConfirmRequest): Promise<boolean> => {
            if (req.kind === 'enrollPasskey') {
                if (enrollConsentRef.current) return true;
                return (await askEvolustr({ kind: 'enrollPasskey' })) === 'allow';
            }
            if (req.kind === 'rotateMaster') return false; // "Replace my key" isn't offered here yet
            // What does allowing this app also need? Read the signer vault first (no prompt, nothing published).
            const caps = await evolustr.capabilities(selfCaller);
            if (caps.ok && oauth) {
                // The vault on the relays says how, also over this site's memory (#66).
                if (caps.value.nsecProtected) setCustody('sk');
                else if (caps.value.signerPasskey) setCustody('passkey');
            }
            const ready = caps.ok && (caps.value.ready || caps.value.signerPasskey);
            const needsSetup = !ready && !(oauth && custodyRef.current === 'sk');
            const setup = !needsSetup ? 'none' : oauth && custodyRef.current === null ? 'choose' : 'passkey';
            const apps = loadAllowedApps(pubkey);
            if (setup === 'none' && apps.includes(req.appId)) return true;

            const answer = await askEvolustr({ kind: 'appKey', appId: req.appId, setup, shared });
            if (answer === 'deny') return false;
            if (answer === 'allow-sk') setCustody('sk');
            if (answer === 'allow-passkey') {
                const before = custodyRef.current;
                setCustody('passkey');
                try {
                    await enroll();
                } catch (e) {
                    if (before !== 'passkey' && oauth) {
                        custodyRef.current = before;
                        if (before) saveCustody(pubkey, before);
                    }
                    throw e;
                }
            }
            void allowedAppsRef.current.allow(req.appId); // and syncs, M being unlocked now (#88)
            return true;
        };

        evolustr = createHostSigner({
            pubkey,
            relays: publishRelaysKey.split(' ').filter(Boolean),
            getSecretKey: oauth ? () => privateKeyRef.current : null,
            sign: oauth
                ? async event => {
                    const sk = privateKeyRef.current;
                    if (!sk) throw new Error('Not authenticated');
                    return finalizeEvent({ ...event, tags: event.tags.map(t => [...t]) }, sk);
                }
                : signThroughBridge(postToParent, pubkey),
            custody: () => custodyRef.current,
            passkeys: passkeys.passkeys,
            confirm,
            requestGesture: askGesture,
        });
        evolustrRef.current = evolustr; void allowedAppsRef.current.sync(); // M may be unlocked already (#88)
        for (const w of evolustrWaitersRef.current.splice(0)) w(evolustr);
        return () => {
            if (evolustrRef.current === evolustr) evolustrRef.current = null;
        };
    }, [evolustrPubkey, holdsNsec, publishRelaysKey, askEvolustr, postToParent, shared]);

    // Status for the settings: read when they open.
    // biome-ignore lint/correctness/useExhaustiveDependencies: re-read when the identity changes too (evolustrPubkey), selfCaller is constant
    useEffect(() => {
        if (view !== 'profile') return;
        const evolustr = evolustrRef.current;
        if (!evolustr) return;
        let stale = false;
        evolustr.capabilities(selfCaller).then(r => {
            if (stale || !r.ok) return;
            const c = r.value;
            setEvolustrStatus({ setUp: c.ready || c.signerPasskey || c.nsecProtected, nsecProtected: c.nsecProtected, signerPasskey: c.signerPasskey, nsecExposed: c.nsecExposed });
        });
        return () => { stale = true; };
    }, [view, evolustrPubkey]);

    const sheetShown = sharedSignIn.sheet !== null || ownSignerFlow.sheet !== null; // ── RESIZE on view changes; a sheet over 'login' stays modal-sized (#124)
    useEffect(() => {
        if (view === 'loading' || view === 'working') return; // keep the size (#212)
        if (view === 'error') {
            postToParent(errorCollapsed
                ? { type: 'RESIZE', state: 'button' }
                : { type: 'RESIZE', state: 'modal', height: ERROR_CARD_HEIGHT });
            return;
        }
        const resizeState =
            (view === 'login' && !sheetShown) || view === 'signing-in' ? 'button' :
                view === 'avatar' ? 'avatar' :
                    'modal';
        postToParent({ type: 'RESIZE', state: resizeState });
    }, [view, errorCollapsed, postToParent, sheetShown]);

    // ── Bootstrap: run once on mount ──────────────────────────────────────────
    // biome-ignore lint/correctness/useExhaustiveDependencies: the bootstrap runs once on mount; later prop changes don't restart it
    useEffect(() => {
        let cancelled = false;

        const bootstrap = async () => {
            // 1. Embedding check
            if (!validateEmbedding(parentOrigin)) {
                showError('Unauthorized context', 'This signer must be embedded in an authorized page.', 'NOT_EMBEDDED');
                return;
            }
            // Only the direct parent's origin is known: a third site framing it
            // would control what the user sees around the signer (#62).
            if (isNestedFrame()) {
                showError('Unsupported embedding', 'The page using this signer must not be inside another frame.', 'NESTED_FRAME');
                return;
            }

            // 2. Protocol handshake: refuse a bridge this signer can't talk to
            // instead of misreading its messages.
            if (!SUPPORTED_PROTOCOLS.includes(protocol)) {
                showError('Version mismatch', `nostr-bridge.js speaks protocol ${protocol}; this signer supports ${SUPPORTED_PROTOCOLS.join(', ')}.`, 'PROTOCOL_UNSUPPORTED');
                return;
            }
            // Shared mode: the operator's signed block list too (#65).
            const blocked = blockedBuiltIn || (shared && ROOT_PUBKEY_VALID
                && await isBlockedBySignedList(parentOrigin, ROOT_PUBKEY_HEX, REGISTRY_RELAYS));
            if (cancelled) return;
            // Blocked: no Google/Apple/X, also when the page passed the shared clientId itself.
            const pageClientId = blocked ? '' : clientId;

            // oauth tells the bridge which Google/Apple/X sign-in the page gets:
            // its own clientId, the shared project, or none.
            postToParent({ type: 'SIGNER_HELLO', protocol, oauth: !pageClientId ? 'none' : shared ? 'shared' : 'own' });
            if (blocked) warnParent('SHARED_BLOCKED', "Shared sign-in isn't available for this site. Use your own clientId.");

            // 3. No clientId: no Web3Auth, the Sign in button opens the Nostr signer.
            if (!pageClientId) {
                if (!nostrSigner) {
                    showError('No sign-in method', 'No clientId was given and no Nostr signer is available on the page.', 'NO_SIGN_IN_METHOD');
                    return;
                }
                setView('login');
                postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
                return;
            }

            // Shared sign-in (#80): the widget never runs Web3Auth. The global
            // sign-in runs in the signer's popup; here, this site's cache opens
            // with the device secret, or the user signs in.
            if (shared) return sharedSignIn.restore(() => cancelled);

            // Web3Auth init shows no UI and exposes nothing until a session is
            // resolved below, so it runs while the domain is being checked.
            const w3aInit = initWeb3Auth(clientId, undefined, undefined, document.documentElement.lang).then(
                w3a => ({ w3a, err: null as unknown }),
                (err: unknown) => ({ w3a: null, err }),
            );
            console.log('[signer] initWeb3Auth: start');

            // 4–5. Domain authorization. Shared mode is open to every site, so
            // there is nothing to check: the shared project's allowlist lists
            // only the signer's origin, and a registry entry for its clientId
            // (if anyone claimed one) says nothing about who may use it.
            let auth: Authorization;
            if (shared) {
                auth = { provisional: Promise.resolve(true), final: Promise.resolve(true) };
            } else {
                // The Web3Auth allowlist or the NIP-33 registry (under the root
                // key built into this signer) must list the origin.
                const allowlist = await fetchAllowlist(clientId);
                if (cancelled) return;

                const rootPubkeyMissing = !ROOT_PUBKEY_VALID;
                const checkRegistry = () => checkAuthorization(clientId, parentOrigin, ROOT_PUBKEY_HEX, REGISTRY_RELAYS);

                // Local testing only: the registrar refuses localhost domains, so a build
                // made with VITE_LOCAL_TEST=true (scripts/local.sh) skips the domain
                // checks for localhost parents. Normal builds never set the flag.
                const localTestBypass = import.meta.env.VITE_LOCAL_TEST === 'true' && isLocalhostOrigin(parentOrigin);
                if (localTestBypass) console.warn('[signer] VITE_LOCAL_TEST: skipping domain checks for', parentOrigin);

                // The NIP-33 registry or the Web3Auth allowlist must list the
                // origin; a warning names the one that doesn't.
                if (allowlist.status === 'not_found') {
                    failSetup('Unknown clientId', 'Web3Auth has no project with this clientId.', 'CLIENT_ID_NOT_FOUND');
                    return;
                }
                const allowlisted = allowlist.status === 'ok' && isAllowlisted(allowlist.origins, parentOrigin);
                if (allowlist.status === 'unavailable') {
                    console.warn('[signer] Web3Auth allowlist unavailable (%s); using the NIP-33 registry only', allowlist.reason);
                }

                if (localTestBypass) {
                    auth = { provisional: Promise.resolve(true), final: Promise.resolve(true) };
                } else if (allowlisted) {
                    auth = { provisional: Promise.resolve(true), final: Promise.resolve(true) };
                    if (rootPubkeyMissing) {
                        warnParent('NOT_IN_REGISTRY', 'The NIP-33 registry could not be checked: no root registry public key.');
                    } else {
                        checkRegistry().final.then(ok => {
                            if (!ok && !cancelled) warnParent('NOT_IN_REGISTRY', `"${parentOrigin}" is not registered for this clientId in the NIP-33 registry.`);
                        });
                    }
                } else {
                    // Fail closed if the signer was built without a root pubkey.
                    if (rootPubkeyMissing) {
                        showError('Signer misconfiguration', 'Missing root registry public key. Build the signer with VITE_ROOT_PUBKEY_HEX.', 'MISSING_ROOT_PUBKEY');
                        return;
                    }
                    auth = checkRegistry();
                    if (allowlist.status === 'ok') {
                        auth.final.then(ok => {
                            if (ok && !cancelled) warnParent('NOT_ALLOWLISTED', `"${parentOrigin}" is not in this clientId's Web3Auth allowlist.`);
                        });
                    }
                }
            }
            authFinalRef.current = auth.final;
            const denyDomain = () => failSetup('Access denied', `"${parentOrigin}" is not authorized for this clientId.`, 'DOMAIN_NOT_REGISTERED');

            if (!(await auth.provisional)) {
                if (!cancelled) denyDomain();
                return;
            }
            if (cancelled) return;

            // A newer registry event (from a slower relay) removed this domain:
            // drop Web3Auth so the button falls back like an unregistered domain.
            // No logout — the Web3Auth session belongs to the signer, not this
            // page, and logging out would sign the user out on registered sites.
            let revoked = false;
            auth.final.then(ok => {
                if (ok || cancelled) return;
                revoked = true;
                console.warn('[signer] registry: newer event revokes', parentOrigin);
                const w3a = web3authRef.current;
                web3authRef.current = null;
                w3a?.loginModal?.closeModal();
                denyDomain();
            });

            // 6. Initialize Web3Auth
            const { w3a: initialized, err: initErr } = await w3aInit;
            if (cancelled || revoked) return;
            if (!initialized) {
                console.error('[signer] initWeb3Auth: error', initErr);
                failSetup('Web3Auth init failed', (initErr as Error)?.message ?? String(initErr), 'WEB3AUTH_INIT_FAILED');
                return;
            }
            console.log('[signer] initWeb3Auth: done');
            const w3a: Web3Auth = initialized;
            web3authRef.current = w3a;

            // 7. Resolve existing session.
            // Web3Auth v10 starts connector auto-connect as a non-awaited background
            // task inside init() — w3a.connected is false when init() returns even
            // with a valid cached session.  A fixed-duration await fails on slow
            // networks: the timeout fires before auto-connect finishes, the iframe
            // shows the login button, and the first click on it hits connect()'s
            // "already-connected" short-circuit (which is why "first click works").
            //
            // Fix: stay in 'loading' view and drive transitions from event listeners
            // so the iframe never shows the login button while auto-connect is live.
            // Three terminal events are possible:
            //   "connected"         — auto-connect succeeded  → show avatar
            //   "errored"           — connect() call failed   → show login
            //   "rehydration_error" — sessionId missing/expired → show login
            // A 30 s safety timeout covers the case where none of these fire.

            const w3aAny = w3a as any; // Web3Auth internals (cachedConnector, events)
            const hasProvider = !!getProvider(w3a);

            console.log('[signer] session check: connected=%s provider=%s cachedConnector=%s connectedConnectorName=%s status=%s',
                w3a.connected,
                hasProvider,
                w3aAny.cachedConnector ?? 'null',
                w3aAny.connectedConnectorName ?? 'null',
                w3aAny.status ?? 'unknown');

            const resolveSession = async () => {
                if (!(await auth.final) || cancelled) return;
                console.log('[signer] resolveSession: extracting key');
                try {
                    const km = await extractKey(w3a);
                    console.log('[signer] resolveSession: key extracted, pubkey=%s', km.publicKeyHex);
                    let w3aProfile: { name?: string; picture?: string } | undefined;
                    try {
                        const info = await w3a.getUserInfo();
                        w3aProfile = { name: info.name || undefined, picture: info.profileImage || undefined };
                        console.log('[signer] resolveSession: userInfo ok, name=%s', w3aProfile.name);
                    } catch (e) {
                        console.warn('[signer] resolveSession: getUserInfo failed', e);
                    }
                    if (!cancelled) await siteAccount.afterSiteLogin(km, w3aProfile, 'sign-in');
                } catch (e) {
                    // A "restored" session whose key call fails expired (C16): rule (B), else Sign in again.
                    console.error('[signer] resolveSession: extractKey failed', e);
                    if (!cancelled && !(await siteAccount.restoreWithoutSiteLogin())) {
                        setView('login');
                        postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
                    }
                }
            };

            // w3a.connected can be true from persisted localStorage state even before
            // the connector has re-initialized (status=not_ready, provider=null).
            // Only take the fast path when there is an actual provider available.
            if (w3a.connected && hasProvider) {
                console.log('[signer] fast path: connected with provider, resolving session');
                await resolveSession();
                return;
            }

            // Determine whether auto-connect will run: either cachedConnector or
            // connectedConnectorName is set from the persisted Web3Auth-state.
            const hasCachedSession = !!(w3aAny.cachedConnector || w3aAny.connectedConnectorName);
            if (!hasCachedSession) {
                console.log('[signer] no cached session → show login');
                if (await siteAccount.restoreWithoutSiteLogin()) return; // rule (B), #83
                setView('login');
                postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
                return;
            }

            // auto-connect is in-flight; stay in 'loading' view and wait for events.
            // cachedConnector is set: auto-connect is running in the background.
            // Register event callbacks and return from bootstrap(); the iframe stays
            // in 'loading' view until one of the events fires.
            const w3aEmitter = w3aAny;

            const cleanup = (safetyTimer: ReturnType<typeof setTimeout>) => {
                clearTimeout(safetyTimer);
                w3aEmitter.removeListener('connected', onConnected);
                w3aEmitter.removeListener('errored', onFailed);
                w3aEmitter.removeListener('rehydration_error', onFailed);
            };

            // Defined with `let` so they are in scope for cleanup (hoisted).
            let safetyTimer: ReturnType<typeof setTimeout>;

            const onConnected = async () => {
                console.log('[signer] event: connected fired');
                cleanup(safetyTimer);
                if (cancelled) return;
                await resolveSession();
            };

            const onFailed = (eventName: string, err?: unknown) => {
                console.warn('[signer] event: %s fired', eventName, err ?? '');
                cleanup(safetyTimer);
                if (cancelled) return;
                void siteAccount.restoreWithoutSiteLogin().then(ok => { if (!ok && !cancelled) { setView('login'); postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null }); } });
            };

            safetyTimer = setTimeout(() => {
                console.warn('[signer] safety timeout fired — no auto-connect event received in 30 s');
                w3aEmitter.removeListener('connected', onConnected);
                w3aEmitter.removeListener('errored', onFailed);
                w3aEmitter.removeListener('rehydration_error', onFailed);
                if (cancelled) return;
                setView('login');
                postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
            }, 30000);

            w3aEmitter.once('connected', onConnected);
            w3aEmitter.once('errored', (err: unknown) => onFailed('errored', err));
            w3aEmitter.once('rehydration_error', (err: unknown) => onFailed('rehydration_error', err));
            // bootstrap() returns here; the view stays 'loading' until an event fires.
        };

        bootstrap().catch(e => {
            if (!cancelled) showError('Initialization error', (e as Error).message, 'INIT_ERROR');
        });

        return () => { cancelled = true; };
    }, []); // run once on mount

    // ── Event handlers ────────────────────────────────────────────────────────

    const handleConnect = useCallback(async (intent: Intent = 'sign-in') => {
        if (shared) return sharedSignIn.openSheet();
        const w3a = web3authRef.current;
        if (!w3a) {
            // Web3Auth setup failed: the Nostr signer is the only way in.
            if (nostrSigner) postToParent({ type: 'OPEN_NOSTR_SIGNER' });
            return;
        }
        // Expand iframe to modal size so Web3Auth's overlay fits
        postToParent({ type: 'RESIZE', state: 'modal' });
        setView('connecting');
        try {
            // Closing the social-login popup rejects connect() with 5114 but
            // Web3Auth keeps its modal open on the login options; keep waiting
            // on it (at modal size) until the user connects or closes the modal.
            for (;;) {
                try {
                    await w3a.connect();
                    break;
                } catch (e) {
                    if ((e as { code?: number }).code !== 5114) throw e;
                }
            }
            // Web3Auth's modal is gone; a spinner on a card while the key and
            // profile load, at the widget's current size (#212: no shrinking to
            // the button and growing again; 'working' skips the view RESIZE).
            setView('working');
            // Keep the key inside Web3Auth until the registry check is final.
            if (!(await authFinalRef.current) || web3authRef.current !== w3a) return;
            const km = await extractKey(w3a);
            let w3aProfile: { name?: string; picture?: string } | undefined;
            try {
                const info = await w3a.getUserInfo();
                w3aProfile = { name: info.name || undefined, picture: info.profileImage || undefined };
            } catch (_) { }
            await siteAccount.afterSiteLogin(km, w3aProfile, intent);
        } catch (e) {
            // Revoked while the modal was open: the revocation already set the view.
            if (web3authRef.current !== w3a) return;
            // Restore button size (user cancelled or error)
            setView('login');
            const msg = (e as Error).message ?? '';
            if (!/cancel|close|dismiss/i.test(msg)) {
                showError('Login failed', msg, (e as Error).name === 'KEY_EXPORT_OFF' ? 'KEY_EXPORT_OFF' : 'LOGIN_FAILED');
            }
        }
    }, [postToParent, showError, nostrSigner, shared, sharedSignIn, siteAccount]);

    // "Nostr signer or bunker" picked next to Web3Auth's sheet: the bridge opens
    // window.nostr.js on the parent page, and closing Web3Auth rejects connect(),
    // which returns this iframe to the button.
    const handleNostrSigner = useCallback(() => {
        postToParent({ type: 'OPEN_NOSTR_SIGNER' });
        web3authRef.current?.loginModal?.closeModal(); sharedSignIn.closePanel(); // the widget's own panel (#122)
    }, [postToParent, sharedSignIn]);

    const handleSignerCardHeight = useCallback((height: number, card: number) => {
        postToParent({ type: 'RESIZE', state: 'modal', height, card });
    }, [postToParent]);

    const handleApprove = useCallback((rememberChats = false) => {
        confQueueRef.current = approveHead(confQueueRef.current, parentOrigin, rememberChats);
        showNextConfirmation();
    }, [parentOrigin, showNextConfirmation]);

    const handleReject = useCallback(() => {
        confQueueRef.current.shift()?.reject(new Error('User rejected'));
        showNextConfirmation();
    }, [showNextConfirmation]);

    const handleEvolustrAnswer = useCallback((answer: EvolustrAnswer) => {
        const head = confQueueRef.current[0];
        // A passkey popup must open in this click, or the browser blocks it.
        if (head?.evolustr?.kind === 'gesture' && answer === 'allow') passkeysRef.current?.onGesture();
        confQueueRef.current.shift()?.resolve(answer);
        showNextConfirmation();
    }, [showNextConfirmation]);

    // Shared mode (#62): the prompt opens in a popup; its answer applies to the
    // request it was opened for, even if the queue moved on meanwhile.
    const handleReviewInPopup = useCallback(() => {
        const head = confQueueRef.current[0];
        if (!head) return;
        openConfirmPopup(); // synchronously, in this click
        setPopupError('');
        const request = head.evolustr
            ? { kind: 'evolustr' as const, origin: parentOrigin, prompt: head.evolustr }
            : { kind: 'rpc' as const, origin: parentOrigin, method: head.method, params: head.params, chat: head.chat, ...(keyInfo ? { ownPubkey: keyInfo.publicKeyHex } : {}) };
        askInPopup(request).then(answer => {
            if (confQueueRef.current[0] !== head) return;
            if (head.evolustr) handleEvolustrAnswer(answer === 'closed' || answer === 'approve' || answer === 'approve-chats' || answer === 'reject' || answer === 'done' ? 'deny' : answer);
            else if (answer === 'approve' || answer === 'approve-chats') handleApprove(answer === 'approve-chats');
            else handleReject();
        }, (e: Error) => setPopupError(e.message));
    }, [parentOrigin, keyInfo, handleApprove, handleReject, handleEvolustrAnswer]);

    // biome-ignore lint/correctness/useExhaustiveDependencies: only when a new prompt arrives (its seq), not on every change to it
    useEffect(() => { if (signerTab.connected && pendingConf) handleReviewInPopup(); }, [signerTab.connected, pendingConf?.seq]); // prompts to the tab (#90)

    const handleRejectHead = useCallback(() => {
        if (confQueueRef.current[0]?.evolustr) handleEvolustrAnswer('deny');
        else handleReject();
    }, [handleEvolustrAnswer, handleReject]);

    const handleForgetApp = useCallback((appId: string) => void allowedApps.forget(appId), [allowedApps]);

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
            if (!r.ok) throw new Error(r.error.message);
            if (oauth) saveCustody(pubkey, 'passkey');
            setEvolustrMsg('Passkey added ✓');
            const caps = await evolustr.capabilities(selfCaller);
            if (caps.ok) setEvolustrStatus({
                setUp: true, nsecProtected: caps.value.nsecProtected, signerPasskey: caps.value.signerPasskey, nsecExposed: caps.value.nsecExposed,
            });
        } catch (e) {
            custodyRef.current = before;
            // Names the relays that keep refusing, when they blocked it (#177).
            setEvolustrMsg(`Error: ${await explainRelayError((e as Error).message, publishRelays, document.documentElement.lang)}`);
        } finally {
            enrollConsentRef.current = false;
            afterConfirmViewRef.current = 'avatar';
            setEvolustrBusy(false);
        }
    }, [keyInfo, wnjPubkey, publishRelays]);

    const handleSaveProfile = useCallback(async (profile: UserProfile) => {
        const pk = privateKeyRef.current;
        if (!pk || !keyInfo) throw new Error('Not authenticated');
        // The identity's own write relays too (#170).
        await publishProfile(profile, pk, await profileRelays(keyInfo.publicKeyHex, publishRelays));
        setUserProfile(profile);
    }, [publishRelays, keyInfo]);

    const handleLogout = useCallback(async () => {
        if (wnjPubkey) {
            // WNJ profile mode: tell bridge to disconnect WNJ; bridge will send WNJ_DISCONNECT back.
            postToParent({ type: 'WNJ_LOGOUT' });
            return;
        }
        rejectAllConfirmations('Logged out');
        lockEvolustr();
        await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
        sharedSignIn.forget(); siteAccount.forget();
        privateKeyRef.current?.fill(0); // zero the key material before dropping the reference
        privateKeyRef.current = null;
        setKeyInfo(null);
        setBackupAsk(false);
        setUserProfile({});
        setView('login');
        postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    }, [postToParent, wnjPubkey, rejectAllConfirmations, sharedSignIn, siteAccount, lockEvolustr]); // sharedSignIn: its current slot (#117)

    bridgeActionsRef.current = { connect: handleConnect, logout: handleLogout };

    useEffect(() => {
        if (view !== 'login' || !pendingLoginRef.current) return;
        pendingLoginRef.current = false;
        handleConnect();
    }, [view, handleConnect]);

    const handleRelaysChange = useCallback((relays: string[]) => {
        setPublishRelays(relays);
        localStorage.setItem('nostr_signer_relays', JSON.stringify(relays));
    }, []);

    const handleAutoApproveChange = useCallback((kinds: Set<number>) => {
        setAutoApproveKinds(kinds);
        saveAutoApproveKinds(parentOrigin, kinds);
    }, [parentOrigin]);

    const handleEncryptBackup = useCallback((password: string) => {
        const pk = privateKeyRef.current;
        if (!pk) throw new Error('Not authenticated');
        return encryptKeyBackup(pk, password);
    }, []);

    const handleBackedUp = useCallback((method: BackupMethod) => {
        const pk = privateKeyRef.current;
        if (!pk || !keyInfo) return;
        setBackupAsk(false);
        recordBackup(pk, keyInfo.publicKeyHex, method, publishRelays);
    }, [keyInfo, publishRelays]);

    // Shared mode: the key is shown in the popup, not in the iframe (#62).
    const handleExportKey = useCallback(() => {
        const pk = privateKeyRef.current;
        if (!popupPrompts || !pk || !keyInfo) {
            setView('export');
            return;
        }
        openConfirmPopup();
        askInPopup(
            { kind: 'export', nsecStr: keyInfo.nsecStr, npubStr: keyInfo.npubStr, privateKeyHex: bytesToHex(pk), shared },
            e => handleBackedUp(e.backedUp),
        ).catch(() => setView('export'));
    }, [popupPrompts, keyInfo, shared, handleBackedUp]);

    const handleBackupLater = useCallback(() => {
        if (keyInfo) snoozeBackupPrompt(keyInfo.publicKeyHex);
        setBackupAsk(false);
    }, [keyInfo]);
    // ── Render ─────────────────────────────────────────────────────────────────

    if (siteAccount.choice) return siteAccount.choice; // #83: asked while the view is still 'loading'
    if (profileOffer.view && view === 'avatar') return profileOffer.view;
    if (view === 'loading' || view === 'signing-in' || view === 'working') return <LoadingOverlay onCard={view === 'working'} />;
    if (view === 'error' && error) {
        return (
            <ErrorBanner
                msg={error.msg}
                detail={error.detail}
                collapsed={errorCollapsed}
                onDismiss={() => {
                    // After a failed login, Web3Auth still works: back to the button.
                    if (web3authRef.current) setView('login');
                    else setErrorCollapsed(true);
                }}
                onExpand={() => setErrorCollapsed(false)}
            />
        );
    }
    if (ownSignerFlow.sheet) return ownSignerFlow.sheet;
    if (sharedSignIn.sheet) return sharedSignIn.sheet;
    const shortcut = shared ? sharedSignIn.shortcut : undefined; // "Continue with Google" (#149)
    if (view === 'login') return <LoginView onConnect={() => handleConnect('sign-in')} onSignUp={!shared && clientId ? () => handleConnect('sign-up') : undefined} notice={setupError} again={urlParams.returning} onProvider={shortcut ? () => sharedSignIn.startWith(shortcut) : undefined} provider={shortcut} />;
    // Web3Auth's modal is open and draws its own UI over the iframe; under that
    // sheet, offer the parent page's Nostr signer (if any) and link the library
    // (unless the host page turned the link off).
    if (view === 'connecting') {
        return <NostrSignerCard kind={nostrSigner} poweredBy={poweredBy} onClick={handleNostrSigner} onHeight={handleSignerCardHeight} ownSigner={ownSignerFlow.link} />;
    }

    if (view === 'confirm' && pendingConf && (popupPrompts || signerTab.connected) &&
        (pendingConf.evolustr ? pendingConf.evolustr.kind === 'appKey' : needsTopLevelPrompt(pendingConf.method, pendingConf.params))) {
        return (
            <ReviewInPopupView
                key={pendingConf.seq}
                origin={parentOrigin}
                waiting={pendingConf.waiting}
                onReview={handleReviewInPopup}
                onReject={handleRejectHead}
                error={popupError}
            />
        );
    }

    if (view === 'confirm' && pendingConf?.evolustr) {
        return (
            <EvolustrPromptView
                key={pendingConf.seq}
                prompt={pendingConf.evolustr}
                origin={parentOrigin}
                waiting={pendingConf.waiting}
                onAnswer={handleEvolustrAnswer}
            />
        );
    }

    if (view === 'confirm' && pendingConf) {
        return (
            <ConfirmView
                key={pendingConf.seq}
                confirmation={pendingConf}
                origin={parentOrigin}
                {...(keyInfo ? { ownPubkey: keyInfo.publicKeyHex } : {})}
                onApprove={handleApprove}
                onReject={handleReject}
            />
        );
    }

    if (view === 'export' && keyInfo) {
        return (
            <KeyExportView
                nsecStr={keyInfo.nsecStr}
                npubStr={keyInfo.npubStr}
                onEncrypt={handleEncryptBackup}
                onBackedUp={handleBackedUp}
                onBack={() => setView('profile')}
                shared={shared}
            />
        );
    }

    if (view === 'profile' && keyInfo) {
        return (
            <ProfileModal
                keyInfo={keyInfo}
                profile={userProfile} profileLoading={profileLoading}
                publishRelays={publishRelays}
                autoApproveKinds={autoApproveKinds}
                origin={parentOrigin}
                isWnjMode={!!wnjPubkey}
                shared={shared} keyInWindow={popupPrompts}
                backupAsk={backupAsk}
                onBackupLater={handleBackupLater}
                onSaveProfile={handleSaveProfile}
                onExportKey={handleExportKey}
                onBackUp={shared ? sharedSignIn.backUp : undefined}
                onLogout={handleLogout}
                onRelaysChange={handleRelaysChange}
                onAutoApproveChange={handleAutoApproveChange}
                onClose={() => setView('avatar')}
                onOpenTab={signerTab.open}
                identitySection={sharedSignIn.switcher ?? siteAccount.bringOver}
                evolustrSection={
                    <EvolustrSettings
                        status={evolustrStatus}
                        apps={allowedApps.apps}
                        holdsNsec={!wnjPubkey}
                        custody={custodyRef.current} shared={shared}
                        busy={evolustrBusy}
                        message={evolustrMsg}
                        onForgetApp={handleForgetApp}
                        onAddPasskey={handleEvolustrPasskey}
                    />
                }
            />
        );
    }

    // Default: avatar view
    const avatarUrl = userProfile.picture || DEFAULT_AVATAR;
    return <AvatarView avatarUrl={avatarUrl} attention={backupAsk || (!wnjPubkey && safariNoticeDue())} onClick={() => setView('profile')} />;
}
