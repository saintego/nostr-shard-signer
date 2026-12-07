// Gathers what the group rule (groupRule.ts) needs for one request (#272): the
// event now at the address, a deletion's targets, the user's inbox relays,
// whether a vault update only adds wraps (evolustr SPEC §5.5 rule 2, #76) and
// whether a decrypt is a chat, this app's vault (checked after decrypting,
// #287) or text this site encrypted to the user (#294). Then decides.

import { isProtectedEvent } from '@evolustr/signer';
import { decryptContent } from './chatAccess';
import type { EvolustrSigner } from './evolustr';
import { eventVerdict, otherVerdict, type Verdict } from './groupRule';
import { groupOfKind, RELAY_LOGIN } from './groups';
import { deletesOwn } from './ownDeletion';
import { queryRelays } from './relayPublish';
import {
  addressOf,
  currentAt,
  type DecideDeps,
  type Decision,
  deletionTargets,
  deviceRecords,
  isAllowedUpload,
  isMarkedUsedElsewhere,
  parseRequest,
  privateChange,
  recorder,
  siteRecords,
} from './trustCheck';
import {
  isAddressable,
  isList,
  isReplaceable,
  removesEntries,
  type SignRequest,
  trustDecision,
} from './trustRule';
import { isSiteDataDecrypt } from './siteData';
import { isOwnVaultDecrypt } from './vaultDecrypt';

export interface GroupDeps extends DecideDeps {
  /** This site is the account's own (#272 section 3). */
  readonly own: boolean;
  /** The Evolustr signer, for this app's vault (null with none yet). */
  readonly evolustr: EvolustrSigner | null;
  /** Events this site signed (Activity), for deletions of its own posts. */
  readonly signedHere: ReadonlySet<string>;
}

export interface GroupDecision {
  readonly verdict: Verdict;
  /** Call with the signed event, as for the trust rule. */
  readonly record?: Decision['record'];
  /** The first event at its address (Activity shows who created it). */
  readonly created: boolean;
}

// ── The user's inbox relays (10050), for relay logins ─────────────────────────

const INBOX_TTL_MS = 10 * 60_000;
const inboxCache = new Map<string, { readonly at: number; readonly relays: readonly string[] }>();

const normalizeRelay = (url: string) => url.trim().toLowerCase().replace(/\/+$/, '');

async function inboxRelays(pubkey: string, relays: readonly string[]): Promise<readonly string[]> {
  const cached = inboxCache.get(pubkey);
  if (cached && Date.now() - cached.at < INBOX_TTL_MS) return cached.relays;
  const events = await queryRelays({ kinds: [10050], authors: [pubkey] }, [...relays]).catch(
    () => null
  );
  const newest = (events ?? []).sort((a, b) => b.created_at - a.created_at)[0];
  const found = (newest?.tags ?? [])
    .filter((t) => t[0] === 'relay' && typeof t[1] === 'string')
    .map((t) => normalizeRelay(t[1] as string));
  if (events !== null) inboxCache.set(pubkey, { at: Date.now(), relays: found });
  return found;
}

// ── Evolustr: this app's own vault ────────────────────────────────────────────

const callerOf = (origin: string) => ({ identity: 'verified' as const, origin });

async function vaultKind(
  evolustr: EvolustrSigner | null,
  origin: string,
  evt: SignRequest,
  pubkey: string
): Promise<'create' | 'additive' | 'other'> {
  if (!evolustr) return 'other';
  try {
    const r = await evolustr.checkVaultUpdate(callerOf(origin), { ...evt, pubkey });
    if (!r.ok) return 'other';
    return r.value.create ? 'create' : 'additive';
  } catch {
    return 'other';
  }
}

// ── Deletions of this site's own posts ────────────────────────────────────────

const ownDeletion = (evt: SignRequest, deps: GroupDeps) => {
  const records = deviceRecords(deps.pubkey);
  return deletesOwn(evt, {
    pubkey: deps.pubkey,
    signedHere: deps.signedHere,
    lastSignedAt: (address) => siteRecords(deps, records, address).lastSignedId,
    currentIdAt: async (kind, d) => {
      const now = await currentAt(
        { kind, tags: [['d', d]], content: '', created_at: 0 },
        deps.pubkey,
        deps.relays
      );
      return now === null || now === undefined ? now : now.id;
    },
  });
};

// ── The decision ──────────────────────────────────────────────────────────────

async function signEventDecision(params: string[], deps: GroupDeps): Promise<GroupDecision> {
  const evt = parseRequest(params);
  if (!evt) return { verdict: { action: 'ask', reason: 'always', popup: true }, created: false };
  const isProtected = isProtectedEvent({ kind: evt.kind, tags: evt.tags as string[][] });
  if (!isProtected && groupOfKind(evt.kind, isList) === null)
    return { verdict: { action: 'kind' }, created: false };
  const replaceable = isReplaceable(evt.kind) || isAddressable(evt.kind);
  const current = replaceable ? await currentAt(evt, deps.pubkey, deps.relays) : null;
  const priv = privateChange(evt, current, deps);
  const deleteTargets = await deletionTargets(evt, deps);
  const records = deviceRecords(deps.pubkey);
  const address = addressOf(evt, deps.pubkey);
  const trust = trustDecision(evt, {
    ...(deleteTargets === undefined ? {} : { deleteTargets }),
    pubkey: deps.pubkey,
    isProtectedD: (d) => isProtectedEvent({ kind: 30078, tags: [['d', d]] }),
    // Every kind: the group's setting decides, not the per-kind list.
    autoApproveKinds: new Set([evt.kind]),
    isProtected,
    isAllowedUpload: true,
    usedElsewhere: deps.usedElsewhere ?? isMarkedUsedElsewhere(deps.pubkey),
    trusted: false, // replacing what other apps wrote always asks (#295)
    current,
    ...siteRecords(deps, records, address),
    privateEntries: priv,
    now: Math.floor(Date.now() / 1000),
    groups: true,
  });
  const relay = evt.tags.find((t) => t[0] === 'relay')?.[1];
  const inbox =
    evt.kind === RELAY_LOGIN && typeof relay === 'string'
      ? (await inboxRelays(deps.pubkey, deps.relays)).includes(normalizeRelay(relay))
      : false;
  const verdict = eventVerdict({
    evt,
    trust,
    current,
    isProtected,
    ...(isProtected
      ? { vault: await vaultKind(deps.evolustr, deps.origin, evt, deps.pubkey) }
      : {}),
    removes: removesEntries(current, evt, priv),
    own: deps.own,
    deletesOwn: evt.kind === 5 && (await ownDeletion(evt, deps)),
    inboxRelay: inbox,
    mediaHost: isAllowedUpload(evt.tags),
  });
  return {
    verdict,
    created: replaceable && current === null,
    ...(replaceable ? { record: recorder(deps, address, current, evt, priv) } : {}),
  };
}

/** What a request needs under permission groups. */
export async function decideGroups(
  method: string,
  params: string[],
  deps: GroupDeps
): Promise<GroupDecision> {
  if (method === 'sign_event') return signEventDecision(params, deps);
  const content = decryptContent(method, params, deps.secretKey);
  const chat = content?.what === 'chat';
  const marmot = content?.what === 'marmot';
  const siteData =
    !chat &&
    !marmot &&
    (await isSiteDataDecrypt(method, params, deps.secretKey, deps.pubkey, deps.origin));
  const vault =
    !chat &&
    !marmot &&
    !siteData &&
    (await isOwnVaultDecrypt(method, params, { ...deps, caller: callerOf(deps.origin) }));
  return {
    verdict: otherVerdict({
      method,
      chatDecrypt: chat,
      marmotDecrypt: marmot,
      ownVaultDecrypt: vault,
      siteData,
      ...(content?.what === 'other' && content.kind !== undefined ? { inside: content.kind } : {}),
    }),
    created: false,
  };
}
