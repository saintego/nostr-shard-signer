// What a request needs under permission groups (#272), pure: the caller
// gathers the facts (the trust rule's decision, the event now at the address,
// whether a decrypt is chat or this app's vault…), this decides.
//
//   grant:  the group's setting for this site decides (grantsModel.ts);
//   ask:    a question for this request alone, whatever the settings say.
//           `popup`: in the signer's popup, where the page can't cover it.
//           These are #272 section 4: a site could leak or overwrite another
//           site's data, or take the account;
//   kind:   a kind the signer doesn't know: today's question per kind;
//   sign / refuse: no question.

import {
  BLOSSOM_AUTH,
  blossomLevel,
  type GrantTarget,
  type GroupId,
  groupOfKind,
  HTTP_AUTH,
  hostOfUrl,
  hostTarget,
  type Level,
  levelTarget,
  REDIRECT_KINDS,
  RELAY_LOGIN,
} from './groups';
import { partOfKind } from './groupParts';
import {
  type AskReason,
  isAddressable,
  isList,
  isReplaceable,
  type RefuseReason,
  type SignRequest,
  type TrustDecision,
  VANISH_KIND,
} from './trustRule';

/** Why a request asks on its own, beyond the trust rule's reasons. */
export type GroupAskReason =
  | AskReason
  /** Changes where notes, private messages or key packages go. */
  | 'redirect'
  /** Deletes something this site didn't publish (or Activity no longer shows). */
  | 'not-own-delete'
  /** Decrypts something that is neither a chat nor this site's own data. */
  | 'private-data';

export type Verdict =
  | { readonly action: 'sign' }
  | { readonly action: 'refuse'; readonly reason: RefuseReason }
  | {
      readonly action: 'ask';
      readonly reason: GroupAskReason;
      readonly popup: boolean;
      /** `private-data` of the user's own: the kind of the event it holds, which the question names (#299). */
      readonly inside?: number;
    }
  | { readonly action: 'grant'; readonly target: GrantTarget }
  | { readonly action: 'kind' };

const ask = (reason: GroupAskReason, popup = true, inside?: number): Verdict => ({
  action: 'ask',
  reason,
  popup,
  ...(inside === undefined ? {} : { inside }),
});
/** The group and level's grant, for the request's part (#295, groupParts.ts). */
const grant = (group: GroupId, level: Level, part: string | undefined): Verdict => ({
  action: 'grant',
  target: { ...levelTarget(group, level), ...(part ? { part } : {}) },
});
/** A signed event's grant: its part follows from its kind. */
const grantKind = (group: GroupId, kind: number, level: Level = 'create'): Verdict =>
  grant(group, level, partOfKind(group, kind, level));

/** The facts about a sign_event request. */
export interface EventFacts {
  readonly evt: SignRequest;
  /** The trust rule's decision, made in groups mode (every kind allowlisted). */
  readonly trust: TrustDecision;
  /** The event now at the address: null if none, undefined if the relays didn't say. */
  readonly current:
    | { readonly tags: readonly (readonly string[])[]; readonly content: string }
    | null
    | undefined;
  /** An Evolustr vault event (always protected). */
  readonly isProtected: boolean;
  /**
   * Protected events: `create`, the first vault of the calling app; `additive`,
   * an update of its vault that only adds wraps (evolustr SPEC §5.5 rule 2,
   * #76); `other`, anything else.
   */
  readonly vault?: 'create' | 'additive' | 'other';
  /** A list change that takes entries out (trustRule.removesEntries). */
  readonly removes: boolean;
  /** This site is the account's own (#272 section 3). */
  readonly own: boolean;
  /** Deletions: every target is something this site published (Activity, records). */
  readonly deletesOwn?: boolean;
  /** Relay logins: the relay is one of the user's inbox relays (10050). */
  readonly inboxRelay?: boolean;
  /** HTTP logins: the URL is on a known media host (uploads). */
  readonly mediaHost?: boolean;
}

const tagValue = (tags: readonly (readonly string[])[], name: string) =>
  tags.find((t) => t[0] === name)?.[1];

const sameContent = (
  a: { readonly tags: readonly (readonly string[])[]; readonly content: string },
  b: SignRequest
) => a.content === b.content && JSON.stringify(a.tags) === JSON.stringify(b.tags);

/** Relay lists decide where things go: a first one is the group's Create on the own site only. */
function redirectVerdict(group: GroupId, f: EventFacts): Verdict {
  if (f.current === null) return f.own ? grantKind(group, f.evt.kind) : ask('redirect');
  // Publishing the same list again changes nothing.
  if (f.current && sameContent(f.current, f.evt)) return grantKind(group, f.evt.kind);
  return ask('redirect');
}

/** Logins: per relay host or web host, or the uploads group. */
function loginVerdict(f: EventFacts): Verdict {
  const { kind, tags } = f.evt;
  if (kind === RELAY_LOGIN) {
    if (f.inboxRelay) return grant('chats', 'create', 'read'); // they serve the user's private messages
    const host = hostOfUrl(tagValue(tags, 'relay'), ['wss:', 'ws:']);
    return host
      ? { action: 'grant', target: hostTarget('relayLogin', host) }
      : ask('always', false);
  }
  if (kind === BLOSSOM_AUTH) return grantKind('uploads', kind, blossomLevel(tags));
  // HTTP_AUTH (NIP-98): known media hosts are uploads; any other host on its own.
  if (f.mediaHost) return grantKind('uploads', kind);
  const host = hostOfUrl(tagValue(tags, 'u'), ['https:']);
  return host ? { action: 'grant', target: hostTarget('webLogin', host) } : ask('always', false);
}

/** The level of a change the trust rule found safe: Create, unless it replaces or removes. */
function levelOf(f: EventFacts): 'create' | 'replace' {
  const { kind } = f.evt;
  if (!(isReplaceable(kind) || isAddressable(kind))) return 'create';
  if (f.current === null) return 'create';
  return isList(kind) && !f.removes ? 'create' : 'replace';
}

/** The verdict for a sign_event request. */
export function eventVerdict(f: EventFacts): Verdict {
  if (f.trust.action === 'refuse') return f.trust;
  const { kind } = f.evt;
  if (kind === VANISH_KIND) return ask('vanish');
  // Evolustr vaults: only this app's own, created or only added to, go by Sync.
  if (f.isProtected)
    return f.vault === 'create' || f.vault === 'additive'
      ? grant('sync', 'create', 'write')
      : ask('protected');
  const group = groupOfKind(kind, isList);
  if (group === null) return { action: 'kind' };
  // Logins dated in the future, or the like: the trust rule's question, in the widget.
  if (LOGIN_KINDS.has(kind))
    return f.trust.action === 'ask' ? ask(f.trust.reason, false) : loginVerdict(f);
  // Replacing another site's data, removing entries others added, an unknown
  // current version, an identity whose key is also elsewhere: ask each time.
  if (f.trust.action === 'ask') return ask(f.trust.reason);
  return groupedVerdict(group, f);
}

const LOGIN_KINDS: ReadonlySet<number> = new Set([RELAY_LOGIN, BLOSSOM_AUTH, HTTP_AUTH]);

/** A change the trust rule found safe: its group and level. */
function groupedVerdict(group: GroupId, f: EventFacts): Verdict {
  const { kind } = f.evt;
  if (REDIRECT_KINDS.has(kind)) return redirectVerdict(group, f);
  if (kind === 5) return f.deletesOwn ? grantKind('posting', 5, 'replace') : ask('not-own-delete');
  // Marmot keys and key packages rotate: publishing them is always Create.
  if (group === 'marmot' || group === 'chats') return grantKind(group, kind);
  return grantKind(group, kind, levelOf(f));
}

/** The facts about a request that signs nothing. */
export interface OtherFacts {
  readonly method: string;
  /** A NIP-17 seal or message, checked after decrypting (#252). */
  readonly chatDecrypt?: boolean;
  /** A Marmot device link the user sent themselves (#299): Marmot's "Add this device to your groups". */
  readonly marmotDecrypt?: boolean;
  /** Something else the user encrypted to themselves: the kind of the event it holds. */
  readonly inside?: number;
  /** Ciphertext found in this app's own vault, to the user's own key (#241, #76). */
  readonly ownVaultDecrypt?: boolean;
  /** Text this site encrypted to the user, marked when it was encrypted (#294). */
  readonly siteData?: boolean;
}

/** The verdict for decrypts, encrypts and the public key. */
export function otherVerdict(f: OtherFacts): Verdict {
  switch (f.method) {
    case 'get_public_key':
    case 'nip44_encrypt': // the page already knows the text
      return { action: 'sign' };
    case 'nip44_decrypt':
    case 'nip04_decrypt':
      if (f.chatDecrypt) return grant('chats', 'create', 'read');
      if (f.marmotDecrypt) return grant('marmot', 'create', '450');
      if (f.ownVaultDecrypt || f.siteData) return grant('sync', 'create', 'read');
      return ask('private-data', true, f.inside);
    default:
      // nip04_encrypt (a NIP-04 message) and unknown methods: today's question.
      return ask('always', false);
  }
}
