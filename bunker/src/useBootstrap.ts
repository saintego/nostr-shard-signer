// What the signer does once when it loads: check the page, then restore the session.
import type { Web3Auth } from '@web3auth/modal';
import { type RefObject, useEffect } from 'react';
import type { PostToParent, SetView, ShowError } from './hookTypes';
import { format } from './lib/i18n';
import { isNestedFrame, validateEmbedding } from './lib/origin';
import { REGISTRY_RELAYS, ROOT_PUBKEY_HEX, ROOT_PUBKEY_VALID } from './lib/registryConfig';
import { isBlockedBySignedList } from './lib/sharedSignIn';
import { setupErrorMessages } from './lib/setupErrorMessages';
import { authorizeSite } from './lib/siteAuthorization';
import { useMessages } from './lib/useMessages';
import { extractKey, initWeb3Auth, signInProfile } from './lib/web3auth';
import { restoreWeb3AuthSession } from './lib/web3authRestore';
import type { useSharedSignIn } from './useSharedSignIn';
import type { useSiteAccount } from './useSiteAccount';

// postMessage protocol versions this signer speaks with nostr-bridge.js (see
// PROTOCOL_VERSION there). Keep old versions here while hosted bridges that
// send them may still be cached or pinned.
const SUPPORTED_PROTOCOLS = [1];

interface Deps {
  readonly parentOrigin: string;
  readonly protocol: number;
  readonly clientId: string;
  readonly shared: boolean;
  /** On the built-in block list (#65). */
  readonly blockedBuiltIn: boolean;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly web3authRef: RefObject<Web3Auth | null>;
  readonly authFinalRef: RefObject<Promise<boolean>>;
  readonly sharedSignIn: ReturnType<typeof useSharedSignIn>;
  readonly siteAccount: ReturnType<typeof useSiteAccount>;
  readonly postToParent: PostToParent;
  readonly setView: SetView;
  readonly showError: ShowError;
  readonly failSetup: (msg: string, detail: string, code: string) => void;
  readonly warnParent: (code: string, message: string) => void;
}

/** One run of the bootstrap. */
interface Run extends Deps {
  readonly m: typeof setupErrorMessages.en;
  /** The component unmounted meanwhile. */
  readonly isCancelled: () => boolean;
}

export function useBootstrap(deps: Deps) {
  const m = useMessages(setupErrorMessages);
  // biome-ignore lint/correctness/useExhaustiveDependencies: the bootstrap runs once on mount; later prop changes don't restart it
  useEffect(() => {
    let cancelled = false;
    bootstrap({ ...deps, m, isCancelled: () => cancelled }).catch((e) => {
      if (!cancelled) deps.showError(m.init, (e as Error).message, 'INIT_ERROR');
    });
    return () => {
      cancelled = true;
    };
  }, []); // run once on mount
}

async function bootstrap(run: Run): Promise<void> {
  const problem = pageProblem(run);
  if (problem) return run.showError(...problem);

  const blocked = await isBlocked(run);
  if (run.isCancelled()) return;
  // Blocked: no Google/Apple/X, also when the page passed the shared clientId itself.
  const clientId = blocked ? '' : run.clientId;

  // oauth tells the bridge which Google/Apple/X sign-in the page gets:
  // its own clientId, the shared project, or none.
  const ownOrShared = run.shared ? 'shared' : 'own';
  run.postToParent({
    type: 'SIGNER_HELLO',
    protocol: run.protocol,
    oauth: clientId ? ownOrShared : 'none',
  });
  if (blocked)
    run.warnParent(
      'SHARED_BLOCKED',
      "Shared sign-in isn't available for this site. Use your own clientId."
    );

  // No clientId: no Web3Auth, the Sign in button opens the Nostr signer.
  if (!clientId) {
    if (run.nostrSigner) showLogin(run);
    else run.showError(run.m.noMethod, run.m.noMethodDetail, 'NO_SIGN_IN_METHOD');
    return;
  }
  // Shared sign-in (#80): the widget never runs Web3Auth. The global
  // sign-in runs in the signer's popup; here, this site's cache opens
  // with the device secret, or the user signs in.
  if (run.shared) return run.sharedSignIn.restore(run.isCancelled);
  return startWeb3Auth(run);
}

/** Why the signer can't run in this page (showError's arguments); null if it can. */
function pageProblem({ parentOrigin, protocol, m }: Run): Parameters<ShowError> | null {
  if (!validateEmbedding(parentOrigin)) return [m.notEmbedded, m.notEmbeddedDetail, 'NOT_EMBEDDED'];
  // Only the direct parent's origin is known: a third site framing it
  // would control what the user sees around the signer (#62).
  if (isNestedFrame()) return [m.nested, m.nestedDetail, 'NESTED_FRAME'];
  // Refuse a bridge this signer can't talk to instead of misreading its messages.
  if (SUPPORTED_PROTOCOLS.includes(protocol)) return null;
  const supported = SUPPORTED_PROTOCOLS.join(', ');
  return [m.protocol, format(m.protocolDetail, { protocol, supported }), 'PROTOCOL_UNSUPPORTED'];
}

/** Shared mode: on the built-in block list, or the operator's signed one (#65). */
async function isBlocked({ blockedBuiltIn, shared, parentOrigin }: Run): Promise<boolean> {
  if (blockedBuiltIn) return true;
  if (!shared || !ROOT_PUBKEY_VALID) return false;
  return isBlockedBySignedList(parentOrigin, ROOT_PUBKEY_HEX, REGISTRY_RELAYS);
}

/** The restore is over and found no session: `settled` lets the page stop waiting for one (#277). */
function showLogin({ setView, postToParent }: Run): void {
  setView('login');
  postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null, settled: true });
}

const denyDomain = ({ failSetup, parentOrigin, m }: Run): void =>
  failSetup(m.denied, format(m.deniedDetail, { origin: parentOrigin }), 'DOMAIN_NOT_REGISTERED');

/** A site with its own clientId: check its domain, start Web3Auth, restore the session. */
async function startWeb3Auth(run: Run): Promise<void> {
  const { clientId, parentOrigin, isCancelled, warnParent, failSetup, m } = run;
  // Web3Auth init shows no UI and exposes nothing until a session is
  // resolved below, so it runs while the domain is being checked.
  console.log('[signer] initWeb3Auth: start');
  const starting = initWeb3Auth(clientId, undefined, undefined, document.documentElement.lang).then(
    (w3a) => ({ w3a, err: null as unknown }),
    (err: unknown) => ({ w3a: null, err })
  );

  const site = await authorizeSite(clientId, parentOrigin, isCancelled, warnParent, m);
  if (!site) return;
  if (!site.ok) return site.fatal ? run.showError(...site.error) : failSetup(...site.error);
  const { auth } = site;
  run.authFinalRef.current = auth.final;
  const allowed = await auth.provisional;
  if (isCancelled()) return;
  if (!allowed) return denyDomain(run);
  const isRevoked = watchRevocation(run, auth.final);

  const { w3a, err } = await starting;
  if (isCancelled() || isRevoked()) return;
  if (!w3a) {
    console.error('[signer] initWeb3Auth: error', err);
    return failSetup(m.web3auth, (err as Error)?.message ?? String(err), 'WEB3AUTH_INIT_FAILED');
  }
  console.log('[signer] initWeb3Auth: done');
  run.web3authRef.current = w3a;
  await restoreSession(run, w3a, auth.final);
}

/**
 * A newer registry event (from a slower relay) removed this domain: drop
 * Web3Auth so the button falls back like an unregistered domain. No logout:
 * the Web3Auth session belongs to the signer, not this page, and logging out
 * would sign the user out on registered sites.
 */
function watchRevocation(run: Run, final: Promise<boolean>): () => boolean {
  let revoked = false;
  final.then((ok) => {
    if (ok || run.isCancelled()) return;
    revoked = true;
    console.warn('[signer] registry: newer event revokes', run.parentOrigin);
    const w3a = run.web3authRef.current;
    run.web3authRef.current = null;
    w3a?.loginModal?.closeModal();
    denyDomain(run);
  });
  return () => revoked;
}

async function restoreSession(run: Run, w3a: Web3Auth, final: Promise<boolean>): Promise<void> {
  const { isCancelled, siteAccount } = run;
  await restoreWeb3AuthSession(w3a, {
    connected: async () => {
      if (!isCancelled()) await resolveSession(run, w3a, final);
    },
    noSession: async () => {
      if (!(await siteAccount.restoreWithoutSiteLogin())) showLogin(run); // rule (B), #83
    },
    failed: () => {
      if (isCancelled()) return;
      void siteAccount.restoreWithoutSiteLogin().then((ok) => {
        if (!ok && !isCancelled()) showLogin(run);
      });
    },
    timedOut: () => {
      if (!isCancelled()) showLogin(run);
    },
  });
}

/** Signs the user in from the restored session, once the registry's answer is final. */
async function resolveSession(run: Run, w3a: Web3Auth, final: Promise<boolean>): Promise<void> {
  const { isCancelled, siteAccount } = run;
  if (!(await final) || isCancelled()) return;
  console.log('[signer] resolveSession: extracting key');
  try {
    const km = await extractKey(w3a);
    console.log('[signer] resolveSession: key extracted, pubkey=%s', km.publicKeyHex);
    const profile = await signInProfile(w3a);
    if (!isCancelled()) await siteAccount.afterSiteLogin(km, profile, 'sign-in');
  } catch (e) {
    // A "restored" session whose key call fails expired (C16): rule (B), else Sign in again.
    console.error('[signer] resolveSession: extractKey failed', e);
    if (!isCancelled() && !(await siteAccount.restoreWithoutSiteLogin())) showLogin(run);
  }
}
