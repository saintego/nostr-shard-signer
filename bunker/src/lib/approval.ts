// Which signing requests run without a confirmation prompt, per host site.
//
// Ordinary public content (notes, reactions, wiki pages, lists, calendar
// events…) is signed without asking by default: a wrong one can be fixed by
// publishing again, and prompting for every step of a multi-event action
// teaches users to click Approve without reading. Users can turn each group
// off in Settings. Kinds that replace data the user built up elsewhere
// (profile, follows, relays), deletions and decrypts always ask.
import { npubEncode } from 'nostr-tools/nip19';
import { approvalMessages } from './approvalMessages';
import { isProtectedEvent } from './evolustr';
import { format } from './i18n';

type MessageKey = keyof typeof approvalMessages.en;

export interface KindGroup {
  kinds: number[];
  label: MessageKey;
  defaultOn: boolean;
}

// The groups users can toggle in Settings, in display order.
export const KIND_GROUPS: KindGroup[] = [
  { kinds: [1], label: 'groupNotes', defaultOn: true },
  { kinds: [7], label: 'groupReactions', defaultOn: true },
  { kinds: [1111], label: 'groupComments', defaultOn: true },
  { kinds: [30818], label: 'groupWiki', defaultOn: true },
  { kinds: [10003, 30003], label: 'groupBookmarks', defaultOn: true },
  { kinds: [31922, 31923], label: 'groupCalendar', defaultOn: true },
  { kinds: [30078], label: 'groupAppData', defaultOn: true },
  { kinds: [27235], label: 'groupUploads', defaultOn: true },
  { kinds: [6], label: 'groupReposts', defaultOn: false },
  { kinds: [42], label: 'groupChannels', defaultOn: false },
];

export const DEFAULT_AUTO_APPROVE_KINDS = KIND_GROUPS.filter((g) => g.defaultOn).flatMap(
  (g) => g.kinds
);

// Replace the user's profile, follows or relay list, or delete events: a site
// publishing an empty or stale copy silently wipes data, so these always ask.
const ALWAYS_CONFIRM_KINDS = new Set([0, 3, 5, 10002]);

// Evolustr vault events (kind 30078, d-tag "evolustr:…") hold the keys of the
// user's encrypted app data: a site replacing them can lock the user out of
// that data, so they always ask, even with "App data" auto-approved
// (evolustr SPEC §5.5 rule 2).
function isEvolustrEvent(evt: { kind: number; tags?: unknown }): boolean {
  const tags = Array.isArray(evt.tags) ? evt.tags.filter(Array.isArray) : [];
  return isProtectedEvent({ kind: evt.kind, tags: tags as string[][] });
}

// Kind 27235 (NIP-98) is an HTTP login token for the URL in its `u` tag. Signed
// blindly, a site could act as the user on any service, so only these media
// hosts (and their subdomains) are approved without asking.
const MEDIA_UPLOAD_HOSTS = ['nostr.build'];

function isMediaUploadAuth(evt: { tags?: unknown }): boolean {
  const tags = Array.isArray(evt.tags) ? evt.tags : [];
  const u = tags.find((t): t is string[] => Array.isArray(t) && t[0] === 'u');
  if (!u || typeof u[1] !== 'string') return false;
  try {
    const url = new URL(u[1]);
    if (url.protocol !== 'https:') return false;
    return MEDIA_UPLOAD_HOSTS.some((h) => url.hostname === h || url.hostname.endsWith(`.${h}`));
  } catch (_) {
    return false;
  }
}

/**
 * Requests whose prompt, in shared mode, opens in a top-level popup the page
 * can't cover (#62): decrypts, replacing the profile, follows or relays,
 * deletions, Evolustr vault events, and private messages (their prompt can
 * allow a site to read and send them from then on, #252).
 */
export function needsTopLevelPrompt(method: string, params: string[]): boolean {
  if (method === 'nip04_decrypt' || method === 'nip44_decrypt') return true;
  if (method !== 'sign_event') return false;
  try {
    const evt = JSON.parse(params[0]) as { kind: number; tags?: unknown };
    return ALWAYS_CONFIRM_KINDS.has(evt.kind) || isEvolustrEvent(evt) || evt.kind === 13;
  } catch (_) {
    return true;
  }
}

export function requiresConfirmation(
  method: string,
  params: string[],
  autoApproveKinds: Set<number>
): boolean {
  if (method === 'get_public_key') return false; // the bridge already has it from AUTH_STATE
  if (method === 'nip04_decrypt' || method === 'nip44_decrypt') return true;
  if (method === 'nip04_encrypt') return true; // DM encryption needs explicit consent
  if (method === 'nip44_encrypt') return false; // plaintext already known to parent
  if (method === 'sign_event') {
    try {
      const evt = JSON.parse(params[0]) as { kind: number; tags?: unknown };
      if (ALWAYS_CONFIRM_KINDS.has(evt.kind)) return true;
      if (isEvolustrEvent(evt)) return true;
      if (evt.kind === 27235 && !isMediaUploadAuth(evt)) return true;
      return !autoApproveKinds.has(evt.kind);
    } catch (_) {
      return true;
    }
  }
  return true; // unknown method — always prompt
}

/** What "don't ask again" and Settings call events of a kind. */
export function kindLabel(kind: number, m: typeof approvalMessages.en): string {
  const group = KIND_GROUPS.find((g) => g.kinds.includes(kind));
  if (group) return m[group.label];
  return kind === 22242 ? m.groupRelayLogins : format(m.groupOther, { kind });
}

// ── Persistence ──────────────────────────────────────────────────────────────
// Stored per host site. Browsers that partition third-party storage already
// keep the iframe's localStorage per site; the key makes it so everywhere.

const LEGACY_KEY = 'nostr_signer_auto_kinds';
// The kinds the old, site-wide setting could toggle.
const LEGACY_TOGGLEABLE = [1, 6, 7, 42];

function storageKey(origin: string): string {
  return `${LEGACY_KEY}:${origin}`;
}

export function loadAutoApproveKinds(origin: string): Set<number> {
  try {
    const s = localStorage.getItem(storageKey(origin));
    if (s) return new Set(JSON.parse(s) as number[]);
    // Carry over choices made with the old setting: new defaults, minus kinds
    // the user turned off there, plus kinds they turned on.
    const legacy = localStorage.getItem(LEGACY_KEY);
    const kinds = new Set(DEFAULT_AUTO_APPROVE_KINDS);
    if (legacy) {
      const old = new Set(JSON.parse(legacy) as number[]);
      for (const k of LEGACY_TOGGLEABLE) {
        if (old.has(k)) kinds.add(k);
        else kinds.delete(k);
      }
    }
    return kinds;
  } catch (_) {
    return new Set(DEFAULT_AUTO_APPROVE_KINDS);
  }
}

export function saveAutoApproveKinds(origin: string, kinds: Set<number>): void {
  try {
    localStorage.setItem(storageKey(origin), JSON.stringify([...kinds]));
  } catch (_) {
    /* storage blocked: the choice lasts for this page only */
  }
}

// ── Plain-language descriptions for the confirmation prompt ──────────────────

export interface RequestDescription {
  title: string;
  summary?: string;
  /** Shown as a warning: the action can lose data. */
  warning?: string;
}

const PUBLISH_TITLES: Record<number, MessageKey> = {
  1: 'publishNote',
  6: 'publishRepost',
  7: 'publishReaction',
  42: 'publishChannelMessage',
  1111: 'publishComment',
  10003: 'publishBookmarks',
  30003: 'publishBookmarkSet',
  30078: 'publishAppData',
  30818: 'publishWiki',
  31922: 'publishCalendar',
  31923: 'publishCalendar',
  9734: 'publishZapRequest',
};

function tagValue(tags: string[][], name: string): string | undefined {
  return tags.find((t) => t[0] === name)?.[1];
}

function preview(text: string, max = 140): string {
  const t = text.replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

function hostOf(url: string | undefined): string | undefined {
  try {
    return url ? new URL(url).hostname : undefined;
  } catch (_) {
    return undefined;
  }
}

/** Who is asking, and who the user is: decrypt prompts depend on both (#63). */
export interface RequestContext {
  /** The signed-in user's pubkey (hex). */
  ownPubkey?: string;
  /** The host of the page asking. */
  site?: string;
  /** Data the user encrypted to themselves: the kind of the event it holds, found by the signer (#299). */
  inside?: number | undefined;
}

/** npub1abcd…wxyz */
export function shortNpub(hex: string): string {
  try {
    const npub = npubEncode(hex);
    return `${npub.slice(0, 9)}…${npub.slice(-4)}`;
  } catch (_) {
    return `${hex.slice(0, 8)}…`;
  }
}

type Messages = typeof approvalMessages.en;

export function describeRequest(
  method: string,
  params: string[],
  ctx: RequestContext = {},
  m: Messages = approvalMessages.en
): RequestDescription {
  switch (method) {
    case 'sign_event':
      return describeEvent(params, m);
    case 'nip04_encrypt':
      return { title: m.encryptDm, summary: m.encryptDmSummary };
    case 'nip04_decrypt':
    case 'nip44_decrypt':
      return describeDecrypt(params, ctx, m);
    case 'nip44_encrypt':
      return { title: m.encryptSealed };
    case 'get_public_key':
      return { title: m.sharePublicKey };
    default:
      return { title: m.unknownRequest, summary: format(m.unknownMethod, { method }) };
  }
}

function describeDecrypt(params: string[], ctx: RequestContext, m: Messages): RequestDescription {
  const site = ctx.site || m.theApp;
  const peer = typeof params[0] === 'string' ? params[0].toLowerCase() : '';
  // Encrypted to the user themselves: how apps (e.g. Evolustr's compatible
  // mode) keep private data and keys. Any site can copy such a ciphertext
  // from the user's public events and ask for it (#63).
  if (ctx.ownPubkey && peer === ctx.ownPubkey.toLowerCase()) {
    return {
      title: format(m.ownData, { site }),
      summary:
        ctx.inside === undefined
          ? m.ownDataSummary
          : format(m.ownDataInside, { kind: String(ctx.inside) }),
      warning: format(m.ownDataWarning, { site }),
    };
  }
  return {
    title: format(m.readMessage, { site }),
    summary: format(m.readMessageSummary, {
      peer: shortNpub(peer),
      site: ctx.site || m.theAppFirst,
    }),
  };
}

interface DescribedEvent {
  kind: number;
  tags: string[][];
  content: string;
}

function parseEvent(json: string | undefined): DescribedEvent | null {
  try {
    const evt = JSON.parse(json ?? '') as { kind?: unknown; content?: unknown; tags?: unknown };
    return {
      kind: typeof evt.kind === 'number' ? evt.kind : -1,
      tags: Array.isArray(evt.tags) ? evt.tags.filter(Array.isArray) : [],
      content: typeof evt.content === 'string' ? evt.content : '',
    };
  } catch (_) {
    return null;
  }
}

function describeEvent(params: string[], m: Messages): RequestDescription {
  const evt = parseEvent(params[0]);
  if (!evt) return { title: m.unreadableEvent };
  if (isEvolustrEvent(evt)) {
    return {
      title: m.evolustrKeys,
      summary: m.evolustrKeysSummary,
      warning: m.evolustrKeysWarning,
    };
  }
  return DESCRIBE_KIND[evt.kind]?.(evt, m) ?? describePublish(evt, m);
}

const countTags = (evt: DescribedEvent, name: string) =>
  evt.tags.filter((t) => t[0] === name).length;

const reason = (evt: DescribedEvent, m: Messages) =>
  evt.content ? format(m.reason, { reason: preview(evt.content) }) : undefined;

function profileName(content: string): string | undefined {
  try {
    return (JSON.parse(content) as { name?: string }).name;
  } catch (_) {
    return undefined; // not JSON
  }
}

/** Events that replace data, delete it, or sign in somewhere: each says what can go wrong. */
const DESCRIBE_KIND: Record<number, (evt: DescribedEvent, m: Messages) => RequestDescription> = {
  0: (evt, m) => {
    const name = profileName(evt.content);
    return {
      title: m.profile,
      summary: name ? format(m.newName, { name }) : undefined,
      warning: m.profileWarning,
    };
  },
  3: (evt, m) => ({
    title: m.follows,
    summary: format(m.followsSummary, { count: countTags(evt, 'p') }),
    warning: m.followsWarning,
  }),
  10002: (evt, m) => ({
    title: m.relays,
    summary: format(m.relaysSummary, { count: countTags(evt, 'r') }),
    warning: m.relaysWarning,
  }),
  5: (evt, m) => {
    const count = countTags(evt, 'e') + countTags(evt, 'a');
    return {
      title: count === 1 ? m.deleteOne : format(m.deleteMany, { count }),
      summary: reason(evt, m),
      warning: m.deleteWarning,
    };
  },
  // NIP-62 request to vanish (#73 D13, scenario 24).
  62: (evt, m) => ({ title: m.vanish, summary: reason(evt, m), warning: m.vanishWarning }),
  // NIP-42: proves to a relay who the user is.
  22242: ({ tags }, m) => ({
    title: format(m.relayLogin, { host: hostOf(tagValue(tags, 'relay')) ?? m.aRelay }),
    summary: m.relayLoginSummary,
  }),
  27235: ({ tags }, m) => {
    const url = tagValue(tags, 'u');
    return {
      title: format(m.webLogin, { host: hostOf(url) ?? m.webService }),
      summary: `${tagValue(tags, 'method') ?? m.request} ${url ?? ''}`.trim(),
      warning: m.webLoginWarning,
    };
  },
};

function describePublish({ kind, tags, content }: DescribedEvent, m: Messages): RequestDescription {
  const publish = PUBLISH_TITLES[kind];
  const text = (tagValue(tags, 'title') ?? tagValue(tags, 'name')) || content;
  return {
    title: publish ? m[publish] : format(m.publishOther, { kind }),
    summary: text ? preview(text) : undefined,
  };
}
