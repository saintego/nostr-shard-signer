// Resolves the Web3Auth session a page load starts with.
import type { Web3Auth } from '@web3auth/modal';
import { getProvider } from './web3auth';

/** Web3Auth's untyped internals: its persisted state and its events. */
interface Internals {
  readonly cachedConnector?: string | null;
  readonly connectedConnectorName?: string | null;
  readonly status?: string;
  once(event: string, listener: (err?: unknown) => void): void;
  removeListener(event: string, listener: (err?: unknown) => void): void;
}
const internals = (w3a: Web3Auth) => w3a as unknown as Internals;

interface Outcomes {
  /** There is a session: its key can be asked for. */
  readonly connected: () => Promise<void>;
  readonly noSession: () => Promise<void>;
  /** Restoring the session failed or it expired. */
  readonly failed: () => void;
  /** No answer from Web3Auth in 30 s. */
  readonly timedOut: () => void;
}

/**
 * Web3Auth v10 starts connector auto-connect as a non-awaited background
 * task inside init() — w3a.connected is false when init() returns even
 * with a valid cached session.  A fixed-duration await fails on slow
 * networks: the timeout fires before auto-connect finishes, the iframe
 * shows the login button, and the first click on it hits connect()'s
 * "already-connected" short-circuit (which is why "first click works").
 *
 * Fix: stay in 'loading' view and drive transitions from event listeners
 * so the iframe never shows the login button while auto-connect is live.
 * Three terminal events are possible:
 *   "connected"         — auto-connect succeeded  → show avatar
 *   "errored"           — connect() call failed   → show login
 *   "rehydration_error" — sessionId missing/expired → show login
 * A 30 s safety timeout covers the case where none of these fire.
 */
export async function restoreWeb3AuthSession(w3a: Web3Auth, on: Outcomes): Promise<void> {
  const inner = internals(w3a);
  const hasProvider = !!getProvider(w3a);
  console.log(
    '[signer] session check: connected=%s provider=%s cachedConnector=%s connectedConnectorName=%s status=%s',
    w3a.connected,
    hasProvider,
    inner.cachedConnector ?? 'null',
    inner.connectedConnectorName ?? 'null',
    inner.status ?? 'unknown'
  );

  // w3a.connected can be true from persisted localStorage state even before
  // the connector has re-initialized (status=not_ready, provider=null).
  // Only take the fast path when there is an actual provider available.
  if (w3a.connected && hasProvider) {
    console.log('[signer] fast path: connected with provider, resolving session');
    return on.connected();
  }

  // Auto-connect runs if either is set from the persisted Web3Auth-state.
  if (!(inner.cachedConnector || inner.connectedConnectorName)) {
    console.log('[signer] no cached session → show login');
    return on.noSession();
  }

  // Auto-connect is in flight: the view stays 'loading' until an event fires.
  // The first outcome removes every listener, so a later login's events (a
  // closed Google window emits 'errored') can't reach this restore (#262).
  const listeners: [string, (err?: unknown) => void][] = [
    ['connected', () => settle(() => void on.connected())],
    ['errored', (err) => settle(() => failed('errored', err))],
    ['rehydration_error', (err) => settle(() => failed('rehydration_error', err))],
  ];
  const failed = (eventName: string, err?: unknown) => {
    console.warn('[signer] event: %s fired', eventName, err ?? '');
    on.failed();
  };
  const settle = (outcome: () => void) => {
    clearTimeout(safetyTimer);
    for (const [event, listener] of listeners) inner.removeListener(event, listener);
    outcome();
  };
  const safetyTimer = setTimeout(() => {
    settle(() => {
      console.warn('[signer] safety timeout fired — no auto-connect event received in 30 s');
      on.timedOut();
    });
  }, 30000);
  for (const [event, listener] of listeners) inner.once(event, listener);
}
