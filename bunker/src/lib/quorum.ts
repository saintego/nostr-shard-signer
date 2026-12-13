// The quorum rule for relay reads (#111, #139, #153), the same as the stufftr
// kit's `@stufftr/local` (packages/local/src/relays/quorum.ts), which was ported
// from here: keep the names, signatures and behaviour identical. Once that
// package is on npm, this file becomes a re-export of it (TODO(#175)); each
// project keeps its own relay connection (queryOne: nostr-tools here).
//
// Waiting for enough answers, not all of them (#111): one slow relay mustn't
// hold up a read. Resolves with the answers in hand once `quorum` tasks have
// succeeded, once every task has finished, or after `maxMs`, whichever comes
// first. Failed tasks just don't count.
//
// With `found`, the quorum ends the wait only once some answer satisfies it
// (#153): when the fastest answers hold nothing, the slower ones may hold it,
// so "nothing there" waits for every task, up to `maxMs`.

export function firstAnswers<T>(
  tasks: readonly (() => Promise<T>)[],
  quorum: number,
  maxMs: number,
  found?: (answer: T) => boolean
): Promise<T[]> {
  return new Promise((resolve) => {
    const answers: T[] = [];
    let finished = 0;
    let done = false;
    const end = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve([...answers]);
    };
    const timer = setTimeout(end, maxMs);
    if (tasks.length === 0) return end();
    for (const task of tasks) {
      task().then(
        (answer) => {
          if (done) return;
          answers.push(answer);
          finished++;
          const enough = answers.length >= quorum && (!found || answers.some(found));
          if (enough || finished === tasks.length) end();
        },
        () => {
          if (done) return;
          finished++;
          if (finished === tasks.length) end();
        }
      );
    }
  });
}

/** How long a quorum read waits at most (ms) */
export const QUERY_WAIT_MS = 4000;
/** Relays that must answer before a read stops waiting for the others (#111) */
export const QUERY_QUORUM = 3;
/** Relays that must answer before "nothing there" is believed (D5, #139) */
export const MIN_EMPTY_ANSWERS = 2;

/**
 * What relays' answers say: their events (each once), [] when at least
 * MIN_EMPTY_ANSWERS relays (or all, if fewer) answered with none, and null
 * otherwise: a relay may lag or have dropped it (#139, #141), so the caller
 * mustn't assume there are none.
 */
export function readAnswers<E extends { readonly id: string }>(
  answers: readonly (readonly E[])[],
  relayCount: number
): E[] | null {
  const byId = new Map(answers.flat().map((e) => [e.id, e]));
  if (byId.size > 0) return [...byId.values()];
  return answers.length > 0 && answers.length >= Math.min(MIN_EMPTY_ANSWERS, relayCount)
    ? []
    : null;
}

/**
 * The quorum rule over each relay's answer from `answerOf` (tests give their
 * own): QUERY_QUORUM answers with one holding an event, or every relay when
 * nothing is found (#153), up to `maxMs`. With `all`, every relay up to the
 * time limit: for a read a write builds on (#140, #176).
 */
export async function queryEach<E extends { readonly id: string }>(
  relays: readonly string[],
  answerOf: (relay: string) => Promise<E[]>,
  options: { all?: boolean; maxMs?: number } = {}
): Promise<E[] | null> {
  const answers = await firstAnswers(
    relays.map((relay) => () => answerOf(relay)),
    options.all ? relays.length : Math.min(QUERY_QUORUM, relays.length),
    options.maxMs ?? QUERY_WAIT_MS,
    (events) => events.length > 0
  );
  return readAnswers(answers, relays.length);
}
