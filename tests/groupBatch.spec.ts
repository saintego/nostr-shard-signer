// Several groups in one question (#285): what joins the question on screen, and
// how its answers apply.
import { expect, test } from '@playwright/test';
import {
  answerJoined,
  DENIED,
  inPopup,
  type JoinedAnswer,
  joined,
  NOT_NOW,
  parseJoinedAnswers,
  type Queued,
  widgetAnswers,
} from '../bunker/src/lib/groupQueue';
import { type Access, parseGrantKey } from '../bunker/src/lib/groups';

const log: string[] = [];
const item = (name: string, key: string | null, o: Partial<Queued> = {}) => ({
  name,
  pubkey: 'p',
  ...(key ? { target: parseGrantKey(key) ?? undefined, question: {} } : {}),
  resolve: () => log.push(`${name}:ok`),
  reject: (e: Error) => log.push(`${name}:${e.message}`),
  ...o,
});
const names = (q: readonly { name: string }[]) => q.map((i) => i.name);

test.beforeEach(() => {
  log.length = 0;
});

test('other groups’ questions join the one on screen; requests that ask on their own don’t', () => {
  const queue = [
    item('chats', 'chats:create'),
    item('chats2', 'chats:create'), // the same group: follows the answer, not shown twice
    item('redirect', null, { reason: 'redirect' }),
    item('marmot', 'marmot:create'),
    item('passkey', null, { evolustr: { kind: 'appKey' } }),
    item('other identity', 'sync:create', { pubkey: 'q' }),
    item('sync', 'sync:create'),
  ];
  expect(names(joined(queue))).toEqual(['chats', 'marmot', 'sync']);
  // The head must be a group question itself.
  expect(joined([item('redirect', null, { reason: 'redirect' }), ...queue])).toEqual([]);
  // A question for the popup joins one in the widget and moves them all there (#294).
  const popup = item('sync', 'sync:create', { popup: true });
  const widget = joined([item('lists', 'lists:create'), popup]);
  expect(names(widget)).toEqual(['lists', 'sync']);
  expect(inPopup(widget)).toBe(true);
  expect(inPopup(joined([item('lists', 'lists:create')]))).toBe(false);
  expect(names(joined([{ ...popup }, item('lists', 'lists:create')]))).toEqual(['sync', 'lists']);
});

test('the widget can’t answer for a group that needs the popup (#294)', () => {
  const queue = [item('lists', 'lists:create'), item('sync', 'sync:create', { popup: true })];
  const answers = new Map<string, Access>([
    ['lists:create', 'allow'],
    ['sync:create', 'allow'],
  ]);
  expect([...widgetAnswers(queue, answers).keys()]).toEqual(['lists:create']);
  const left = answerJoined(queue, widgetAnswers(queue, answers));
  expect(log).toEqual(['lists:ok']);
  expect(names(left)).toEqual(['sync']);
});

test('answers apply per group, and only to the groups shown', () => {
  const queue = [
    item('chats', 'chats:create'),
    item('marmot', 'marmot:create'),
    item('chats2', 'chats:create'),
    item('sync', 'sync:create'), // joined after the screen was drawn
    item('lists', 'lists:create'),
  ];
  const answers = new Map<string, Access>([
    ['chats:create', 'allow'],
    ['marmot:create', 'deny'],
    ['lists:create', 'ask'],
  ]);
  const left = answerJoined(queue, answers);
  expect(log).toEqual(['chats:ok', `marmot:${DENIED}`, 'chats2:ok', 'lists:ok']);
  expect(names(left)).toEqual(['sync']);
  expect(left[0]?.question).toEqual({}); // still a question, shown next
});

test('Ask each time: waiting requests of the group ask one by one', () => {
  const queue = [item('chats', 'chats:create'), item('chats2', 'chats:create')];
  const left = answerJoined(queue, new Map([['chats:create', 'ask' as Access]]));
  expect(log).toEqual(['chats:ok']);
  expect(left[0]?.question).toBeUndefined();
});

test('an unticked row stays Not set: its requests are refused this time, nothing kept (#295)', () => {
  const queue = [
    item('lists', 'lists:create'),
    item('uploads', 'uploads:create'),
    item('uploads2', 'uploads:create'), // waiting: refused with it, not asked again at once
  ];
  const answers = new Map<string, JoinedAnswer>([
    ['lists:create', 'allow'],
    ['uploads:create', 'unset'],
  ]);
  expect(answerJoined(queue, answers)).toEqual([]);
  expect(log).toEqual(['lists:ok', `uploads:${NOT_NOW}`, `uploads2:${NOT_NOW}`]);
});

test('the popup’s answers are read strictly', () => {
  expect(parseJoinedAnswers({ 'chats:create': 'allow', 'sync:create': 'unset' })?.size).toBe(2);
  expect(parseJoinedAnswers({ 'chats:create': 'always' })).toBeNull();
  expect(parseJoinedAnswers({})).toBeNull();
  expect(parseJoinedAnswers('allow')).toBeNull();
});
