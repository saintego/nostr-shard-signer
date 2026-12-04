// Which signing requests run without a confirmation prompt, per host site.

import { approvalMessages } from './approvalMessages';
import { isProtectedEvent } from './evolustr';
import { format } from './i18n';
import { npubEncode } from 'nostr-tools/nip19';
//
// Ordinary public content (notes, reactions, wiki pages, lists, calendar
// events…) is signed without asking by default: a wrong one can be fixed by
// publishing again, and prompting for every step of a multi-event action
// teaches users to click Approve without reading. Users can turn each group
// off in Settings. Kinds that replace data the user built up elsewhere
// (profile, follows, relays), deletions and decrypts always ask.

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

export function describeRequest(
  method: string,
  params: string[],
  ctx: RequestContext = {},
  m: typeof approvalMessages.en = approvalMessages.en
): RequestDescription {
  const site = ctx.site || m.theApp;
  switch (method) {
    case 'nip04_encrypt':
      return { title: m.encryptDm, summary: m.encryptDmSummary };
    case 'nip04_decrypt':
    case 'nip44_decrypt': {
      const peer = typeof params[0] === 'string' ? params[0].toLowerCase() : '';
      // Encrypted to the user themselves: how apps (e.g. Evolustr's compatible
      // mode) keep private data and keys. Any site can copy such a ciphertext
      // from the user's public events and ask for it (#63).
      if (ctx.ownPubkey && peer === ctx.ownPubkey.toLowerCase()) {
        return {
          title: format(m.ownData, { site }),
          summary: m.ownDataSummary,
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
    case 'nip44_encrypt':
      return { title: m.encryptSealed };
    case 'get_public_key':
      return { title: m.sharePublicKey };
    case 'sign_event':
      break;
    default:
      return { title: m.unknownRequest, summary: format(m.unknownMethod, { method }) };
  }

  let evt: { kind?: number; content?: string; tags?: string[][] };
  try {
    evt = JSON.parse(params[0]);
  } catch (_) {
    return { title: m.unreadableEvent };
  }
  const kind = evt.kind ?? -1;
  const tags = Array.isArray(evt.tags) ? evt.tags.filter(Array.isArray) : [];
  const content = typeof evt.content === 'string' ? evt.content : '';
  const count = (name: string) => tags.filter((t) => t[0] === name).length;

  if (isEvolustrEvent({ kind, tags })) {
    return {
      title: m.evolustrKeys,
      summary: m.evolustrKeysSummary,
      warning: m.evolustrKeysWarning,
    };
  }

  switch (kind) {
    case 0: {
      let name: string | undefined;
      try {
        name = (JSON.parse(content) as { name?: string }).name;
      } catch (_) {
        /* not JSON */
      }
      return {
        title: m.profile,
        summary: name ? format(m.newName, { name }) : undefined,
        warning: m.profileWarning,
      };
    }
    case 3:
      return {
        title: m.follows,
        summary: format(m.followsSummary, { count: count('p') }),
        warning: m.followsWarning,
      };
    case 10002:
      return {
        title: m.relays,
        summary: format(m.relaysSummary, { count: count('r') }),
        warning: m.relaysWarning,
      };
    case 5: {
      const n = count('e') + count('a');
      return {
        title: n === 1 ? m.deleteOne : format(m.deleteMany, { count: n }),
        summary: content ? format(m.reason, { reason: preview(content) }) : undefined,
        warning: m.deleteWarning,
      };
    }
    case 62:
      // NIP-62 request to vanish (#73 D13, scenario 24).
      return {
        title: m.vanish,
        summary: content ? format(m.reason, { reason: preview(content) }) : undefined,
        warning: m.vanishWarning,
      };
    case 27235: {
      const host = hostOf(tagValue(tags, 'u'));
      return {
        title: format(m.webLogin, { host: host ?? m.webService }),
        summary: `${tagValue(tags, 'method') ?? m.request} ${tagValue(tags, 'u') ?? ''}`.trim(),
        warning: m.webLoginWarning,
      };
    }
  }

  const publish = PUBLISH_TITLES[kind];
  const title = tagValue(tags, 'title') ?? tagValue(tags, 'name');
  return {
    title: publish ? m[publish] : format(m.publishOther, { kind }),
    summary: title ? preview(title) : content ? preview(content) : undefined,
  };
}
