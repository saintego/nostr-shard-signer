// The prompt queue's answers to a group question (#272), pure: the request on
// screen goes through or is refused, and requests waiting for the same group
// follow the new setting.

import type { Access, GrantTarget } from './groups';

export interface Queued {
  readonly pubkey?: string;
  readonly target?: GrantTarget;
  readonly question?: unknown;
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
