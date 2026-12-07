// The prompt queue's answers to a group question (#272), pure: the request on
// screen goes through or is refused, and requests waiting for the same group
// follow the new setting.

import type { Access, GrantTarget } from './groups';

export interface Queued {
  readonly pubkey?: string;
  readonly target?: GrantTarget;
  readonly question?: unknown;
  /** Asks on its own (redirect, another app's data, …): never joined (#285). */
  readonly reason?: unknown;
  /** An Evolustr prompt (a passkey tap): never joined (#285). */
  readonly evolustr?: unknown;
  /** Asked in the signer's popup (#62). */
  readonly popup?: boolean;
  readonly resolve: () => void;
  readonly reject: (e: Error) => void;
}

/** The error the page gets for a request its group's Deny refused. */
export const DENIED = 'Refused: not allowed on this site';

const alike = (a: Queued | undefined, b: Queued) =>
  !!a?.target && a.pubkey === b.pubkey && a.target.key === b.target?.key;

/**
 * Answers the head of the queue with `access`. Allow and Ask each time let
 * this request through; Deny refuses it. Waiting requests of the same group:
 * Allow lets them through, Deny refuses them, Ask turns them into questions
 * about each request. Returns what still waits.
 */
export function answerGroup<T extends Queued>(queue: readonly T[], access: Access): T[] {
  const [head, ...rest] = queue;
  if (!head) return [];
  if (access === 'deny') head.reject(new Error(DENIED));
  else head.resolve();
  const left: T[] = [];
  for (const item of rest) {
    if (!alike(head, item)) left.push(item);
    else if (access === 'allow') item.resolve();
    else if (access === 'deny') item.reject(new Error(DENIED));
    else left.push({ ...item, question: undefined });
  }
  return left;
}

// ── Several groups in one question (#285) ─────────────────────────────────────

/** A question about a whole group, with nothing that makes it ask on its own. */
/** A queued request, before or without its answer callbacks. */
export type Questioned = Omit<Queued, 'resolve' | 'reject'>;

const isGroupQuestion = (q: Questioned | undefined): q is Questioned & { target: GrantTarget } =>
  !!q?.target && !!q.question && !!q.pubkey && !q.reason && !q.evolustr;

/**
 * The questions shown together (#285): the head, when it's a group question,
 * and the first question of each other group waiting for the same identity.
 * One that needs the popup moves them all there (`inPopup`, #294). Requests
 * that ask on their own and passkey prompts stay separate: joining them is how
 * a hostile page would slip one through.
 */
export function joined<T extends Questioned>(queue: readonly T[]): T[] {
  const [head] = queue;
  if (!head || !isGroupQuestion(head)) return [];
  const keys = new Set([head.target.key]);
  const out: T[] = [head];
  for (const item of queue.slice(1)) {
    if (!isGroupQuestion(item) || item.pubkey !== head.pubkey || keys.has(item.target.key))
      continue;
    keys.add(item.target.key);
    out.push(item);
  }
  return out;
}

/** Whether the joined questions go to the popup: one of them needs it (#285, #294). */
export const inPopup = (group: readonly Questioned[]): boolean => group.some((q) => q.popup);

/**
 * Only the answers the widget may give: a question that needs the popup is
 * answered there (#62), even if the widget drew it before it moved (#294).
 */
export function widgetAnswers(
  queue: readonly Questioned[],
  answers: ReadonlyMap<string, Access>
): Map<string, Access> {
  const popup = new Set(joined(queue).flatMap((q) => (q.popup && q.target ? [q.target.key] : [])));
  return new Map([...answers].filter(([key]) => !popup.has(key)));
}

/**
 * Answers the joined questions the user saw, by group key (Allow, Ask each time
 * or Deny each). Each shown request goes through or is refused as with
 * `answerGroup`, and waiting requests of an answered group follow. Groups not
 * in `answers` (joined after the screen was drawn) still wait. Returns what
 * still waits.
 */
export function answerJoined<T extends Queued>(
  queue: readonly T[],
  answers: ReadonlyMap<string, Access>
): T[] {
  const shown = new Set<Questioned>(joined(queue).filter((q) => answers.has(q.target?.key ?? '')));
  const pubkey = queue[0]?.pubkey;
  const left: T[] = [];
  for (const item of queue) {
    const access = item.pubkey === pubkey ? answers.get(item.target?.key ?? '') : undefined;
    if (shown.has(item)) {
      if (access === 'deny') item.reject(new Error(DENIED));
      else item.resolve();
    } else if (!access || !item.target) left.push(item);
    else if (access === 'allow') item.resolve();
    else if (access === 'deny') item.reject(new Error(DENIED));
    else left.push({ ...item, question: undefined });
  }
  return left;
}

const ACCESS: readonly string[] = ['allow', 'ask', 'deny'];

/** The answers to joined questions as the popup sent them, or null if any isn't one. */
export function parseJoinedAnswers(value: unknown): Map<string, Access> | null {
  if (!value || typeof value !== 'object') return null;
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0 || entries.some(([, a]) => typeof a !== 'string' || !ACCESS.includes(a)))
    return null;
  return new Map(entries as [string, Access][]);
}
