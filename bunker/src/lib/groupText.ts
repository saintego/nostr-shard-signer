// The words for a group (#272), pure: names for Settings, and the question for
// a group. Only the signer's own text and verified hosts; nothing from the page.

import type { GroupQuestion } from '../types';
import type { GroupMessages } from './groupMessages';
import type { GrantTarget, GroupId } from './groups';
import { format } from './i18n';

type Key = keyof GroupMessages;

const text = (m: GroupMessages, key: string, values: Record<string, string>) =>
  key in m ? format(m[key as Key], values) : '';

/** A group's name: "Posting", "Log in to relay.example". */
export const groupName = (target: GrantTarget, m: GroupMessages): string =>
  format(m[target.group as GroupId & Key], { host: target.host ?? '' });

/**
 * A request that asks only because its group is on "Ask each time" (#279): it
 * has a group and no reason of its own. Its prompt also offers Allow for the
 * whole group. Requests that always ask have no group, so Allow never covers them.
 */
export const offersAllowAll = (c: {
  readonly target?: GrantTarget;
  readonly reason?: unknown;
  readonly question?: unknown;
}): c is { readonly target: GrantTarget } => !!c.target && !c.reason && !c.question;

export interface QuestionText {
  readonly title: string;
  readonly summary: string;
  /** Lines under it, e.g. which other sites can read these chats. */
  readonly notes: readonly string[];
}

/** The question for a group on `site`. */
export function questionText(
  target: GrantTarget,
  question: GroupQuestion,
  site: string,
  m: GroupMessages
): QuestionText {
  const base = `${target.group}:${target.level}`;
  // '*': paired elsewhere, but which site isn't known on this device yet.
  const others = question.otherSites.map((s) => (s === '*' ? m.anotherSite : s));
  const values = { site, host: target.host ?? '', sites: [...new Set(others)].join(', ') };
  const reconfirm =
    question.reconfirm && (target.group === 'chats' || target.group === 'marmot')
      ? format(target.group === 'chats' ? m.reconfirmChats : m.reconfirmMarmot, values)
      : null;
  const notes =
    question.alsoReading.length > 0 && target.group === 'chats'
      ? [format(m.alsoReading, { sites: question.alsoReading.join(', ') })]
      : [];
  return {
    title: reconfirm ?? text(m, base, values),
    summary: text(m, `${base}Summary`, values),
    notes,
  };
}

/** Why a request asks on its own, if the signer has words for it. */
export const reasonText = (reason: string | undefined, site: string, m: GroupMessages) =>
  reason && reason in m ? format(m[reason as Key], { site }) : undefined;
