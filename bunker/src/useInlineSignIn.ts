// The global sign-in in the widget itself (#122): Web3Auth's panel in the
// iframe, the account looked up here, and the sign-in window only for what a
// page mustn't be able to cover. Used by useSharedSignIn.
import type { Web3Auth } from '@web3auth/modal';
import type { Event } from 'nostr-tools';
import { createElement, useCallback, useRef, useState } from 'react';
import {
  InlineContinue,
  InlineNoAccount,
  InlineSheet,
  SheetHeight,
} from './components/InlineSignInViews';
import { NewAccountView } from './components/NewAccountView';
import { backgroundWrites, timed, withTimeout } from './lib/backgroundWrites';
import { flowDeps } from './lib/flowDeps';
import type { HandedLogin } from './lib/globalPopup';
import {
  afterInlineLogin,
  answerFor,
  createInline,
  handOver,
  type InlineOutcome,
} from './lib/inlineSignIn';
import { type Choice, loginOnce, prepareInstance } from './lib/popupLogin';
import { publishToSignerRelays } from './lib/relayPublish';
import { providerToRemember } from './lib/rememberedProvider';
import { assertSharedSignInAllowed } from './lib/sharedCanary';
import { keepAnswer, type SharedSession, signInGlobally } from './lib/sharedSignIn';
import type { CacheSlot } from './lib/siteCache';

/** Relay and Evolu writes of the widget's sign-ins: the iframe stays, so they just run. */
const writes = backgroundWrites<Event>(publishToSignerRelays);
/** Where the widget's sign-in reads and writes (the same as the window's). */
// In the site's frame: only what this site needs of the account (#138).
const inlineDeps = () => ({ ...flowDeps(writes), defer: writes.track, scope: 'site' as const });
/** The most the lookup may take before the widget says so (#110). */
const STEP_MAX_MS = 25000;

type ParentMessage =
  | { type: 'RESIZE'; state: 'modal' | 'button'; height?: number }
  | { type: 'SIGN_IN_PROVIDER'; provider: string };

interface Deps {
  site: string;
  slot: () => CacheSlot;
  setView: (view: 'login' | 'connecting' | 'signing-in' | 'working') => void;
  postToParent: (msg: ParentMessage) => void;
  onSession: (s: SharedSession) => Promise<void>;
  onFailed: (e: unknown) => void;
  onCancel: () => void;
}

const host = (origin: string) => {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
};

/** Closed without signing in: not an error. */
const cancelled = (e: unknown) =>
  /cancel|closed by the user|5114/i.test((e as Error)?.message ?? String(e));

export function useInlineSignIn({
  site,
  slot,
  setView,
  postToParent,
  onSession,
  onFailed,
  onCancel,
}: Deps) {
  const [step, setStep] = useState<InlineOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  // The instance whose panel is open, so "Nostr signer or bunker" can close it.
  const instanceRef = useRef<Web3Auth | null>(null);
  // An instance made ready before the click (prewarm): a provider's own window
  // must open right after the tap, or Safari blocks it.
  const preparedRef = useRef<Promise<Web3Auth> | null>(null);
  // Who signed in, told to the page once the sign-in is done (#149).
  const providerRef = useRef('');

  /** Hands the provider to the page, in browsers that forget the sign-in (#149). */
  const remember = useCallback(() => {
    const provider = providerToRemember(providerRef.current, navigator.userAgent);
    if (provider) postToParent({ type: 'SIGN_IN_PROVIDER', provider });
  }, [postToParent]);

  /** Shows an outcome: signed in, or a step of the widget's sheet. */
  const settle = useCallback(
    async (outcome: InlineOutcome) => {
      if (outcome.kind === 'signed-in') {
        setStep(null);
        await onSession(await keepAnswer(outcome.answer, slot()));
        return remember();
      }
      setStep(outcome);
      setView('login');
      postToParent({ type: 'RESIZE', state: 'modal' });
    },
    [onSession, slot, setView, postToParent, remember]
  );

  /** Readies Web3Auth before the click, for a remembered provider's button (#149). */
  const prewarm = useCallback(() => {
    if (preparedRef.current) return;
    const prepared = assertSharedSignInAllowed().then(() =>
      prepareInstance(document.documentElement.lang)
    );
    prepared.catch(() => {
      if (preparedRef.current === prepared) preparedRef.current = null; // the click tries again
    });
    preparedRef.current = prepared;
  }, []);

  /**
   * "Continue with Google, X, Facebook and more": Web3Auth's panel here, then
   * the account. With a provider (#149), that provider's window straight away.
   */
  const start = useCallback(
    async (choice: Choice = 'panel') => {
      const prepared = preparedRef.current;
      preparedRef.current = null; // an instance serves one login
      // The button-sized spinner while Web3Auth loads; the panel view only once
      // it's ready (an empty full-size panel flickered there before, #128).
      setView('signing-in');
      postToParent({ type: 'RESIZE', state: 'button' });
      try {
        await assertSharedSignInAllowed(); // the canary (#91), again: its verdict lasts 5 minutes
        const instance =
          (await prepared?.catch(() => null)) ??
          (await prepareInstance(document.documentElement.lang));
        instanceRef.current = instance;
        setView('connecting');
        postToParent({ type: 'RESIZE', state: 'modal' });
        const first = await timed('provider login', loginOnce(instance, choice)).finally(() => {
          // Closed whatever happened: left open, the emptied panel fell over the
          // widget and hid the next step or the error (#123).
          instance.loginModal?.closeModal();
          instanceRef.current = null;
        });
        providerRef.current = first.login.provider;
        // Keep the widget's size until the next step (#212): no shrinking to
        // the button and growing again.
        setView('working');
        const outcome = await timed(
          'account lookup',
          withTimeout(
            afterInlineLogin(first, site, inlineDeps()),
            STEP_MAX_MS,
            'Checking your account took too long'
          )
        );
        if (outcome.kind !== 'none') first.login.key.fill(0);
        await settle(outcome);
      } catch (e) {
        if (cancelled(e)) return onCancel();
        onFailed(e);
      }
    },
    [site, settle, setView, postToParent, onCancel, onFailed]
  );

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (e) {
      setStep(null);
      onFailed(e);
    } finally {
      setBusy(false);
    }
  };

  /** Hands the login to the sign-in window (from the click) and takes its answer. */
  const toWindow = (login: HandedLogin) => {
    const pending = signInGlobally(site, { login }, slot());
    setStep(null);
    setView('signing-in');
    postToParent({ type: 'RESIZE', state: 'button' });
    void pending.then(onSession).then(remember).catch(onFailed);
  };

  const cancel = () => {
    if (step?.kind === 'new-account') writes.track(step.account.close());
    if (step?.kind === 'none') step.first.login.key.fill(0);
    setStep(null);
    onCancel();
  };

  let view = null;
  if (step?.kind === 'none') {
    const s = step;
    view = createElement(InlineNoAccount, {
      provider: s.first.login.provider,
      wasUnlinked: s.wasUnlinked,
      busy,
      onCreate: () =>
        void run(async () => {
          const outcome = await createInline(s.first, site, inlineDeps());
          s.first.login.key.fill(0);
          await settle(outcome);
        }),
      onOther: () => {
        const login = handOver(s.first);
        s.first.login.key.fill(0);
        setStep({ kind: 'window', login });
      },
      onCancel: cancel,
    });
  } else if (step?.kind === 'window') {
    const s = step;
    view = createElement(InlineContinue, {
      site: host(site),
      onContinue: () => toWindow(s.login),
      onCancel: cancel,
    });
  } else if (step?.kind === 'new-account') {
    const s = step;
    view = createElement(
      InlineSheet,
      null,
      createElement(NewAccountView, {
        profile: s.profile,
        busy,
        onContinue: (useProfile: boolean) =>
          void run(async () => {
            if (useProfile) await s.account.publishProfile(s.pubkey, s.profile);
            await settle({
              kind: 'signed-in',
              answer: await answerFor(s.account, s.pubkey, writes.track),
            });
          }),
      })
    );
  }

  /** The page's Nostr signer was picked under the panel: close it (connect() then rejects). */
  const closePanel = () => instanceRef.current?.loginModal?.closeModal();

  // The widget fits its card (#125): the page sizes the iframe to it.
  const fit = useCallback(
    (height: number) => postToParent({ type: 'RESIZE', state: 'modal', height }),
    [postToParent]
  );
  const fitted = view && createElement(SheetHeight.Provider, { value: fit }, view);

  return { start, prewarm, view: fitted, closePanel };
}
