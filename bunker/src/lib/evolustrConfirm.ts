// Asks the user before the Evolustr signer gives an app its key or adds a passkey.
import type { EvolustrAnswer, EvolustrPrompt } from '../types';
import {
  type ConfirmRequest,
  type Custody,
  type EvolustrSigner,
  loadAllowedApps,
  saveCustody,
} from './evolustr';

/** The signer itself, as the caller for status checks. */
export const selfCaller = { identity: 'verified' as const, origin: location.origin };

interface Ref<T> {
  current: T;
}

export interface ConsentDeps {
  readonly pubkey: string;
  /** The signer holds the nsec (OAuth); false with an extension or bunker. */
  readonly holdsNsec: boolean;
  readonly shared: boolean;
  readonly custodyRef: Ref<Custody | null>;
  /** Set by a step that already has the user's OK for a passkey enrollment. */
  readonly enrollConsentRef: Ref<boolean>;
  /** The signer these prompts belong to. */
  readonly signer: () => EvolustrSigner;
  readonly ask: (prompt: EvolustrPrompt) => Promise<EvolustrAnswer>;
  readonly onAllowed: (appId: string) => void;
}

function setCustody(d: ConsentDeps, custody: Custody): void {
  d.custodyRef.current = custody;
  if (d.holdsNsec) saveCustody(d.pubkey, custody);
}

/** What allowing an app also needs. Reads the signer vault (no prompt, nothing published). */
async function neededSetup(d: ConsentDeps): Promise<'none' | 'choose' | 'passkey'> {
  const caps = await d.signer().capabilities(selfCaller);
  if (caps.ok && d.holdsNsec) {
    // The vault on the relays says how, also over this site's memory (#66).
    if (caps.value.nsecProtected) setCustody(d, 'sk');
    else if (caps.value.signerPasskey) setCustody(d, 'passkey');
  }
  if (caps.ok && (caps.value.ready || caps.value.signerPasskey)) return 'none';
  if (!d.holdsNsec) return 'passkey';
  if (d.custodyRef.current === 'sk') return 'none';
  return d.custodyRef.current === null ? 'choose' : 'passkey';
}

/** Protects the keys with a new passkey; the choice before it comes back if that fails. */
async function protectWithPasskey(d: ConsentDeps): Promise<void> {
  const before = d.custodyRef.current;
  setCustody(d, 'passkey');
  d.enrollConsentRef.current = true;
  try {
    const r = await d.signer().enrollPasskey();
    if (!r.ok) throw new Error(r.error.message);
  } catch (e) {
    if (before !== 'passkey' && d.holdsNsec) {
      d.custodyRef.current = before;
      if (before) saveCustody(d.pubkey, before);
    }
    throw e;
  } finally {
    d.enrollConsentRef.current = false;
  }
}

async function confirmAppKey(d: ConsentDeps, appId: string): Promise<boolean> {
  const setup = await neededSetup(d);
  if (setup === 'none' && loadAllowedApps(d.pubkey).includes(appId)) return true;
  const answer = await d.ask({ kind: 'appKey', appId, setup, shared: d.shared });
  if (answer === 'deny') return false;
  if (answer === 'allow-sk') setCustody(d, 'sk');
  if (answer === 'allow-passkey') await protectWithPasskey(d);
  d.onAllowed(appId);
  return true;
}

/** The Evolustr signer's `confirm`. */
export const confirmWithUser =
  (d: ConsentDeps) =>
  async (req: ConfirmRequest): Promise<boolean> => {
    if (req.kind === 'rotateMaster') return false; // "Replace my key" isn't offered here yet
    if (req.kind === 'enrollPasskey')
      return d.enrollConsentRef.current || (await d.ask({ kind: 'enrollPasskey' })) === 'allow';
    return confirmAppKey(d, req.appId);
  };
