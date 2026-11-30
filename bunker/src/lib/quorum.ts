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
