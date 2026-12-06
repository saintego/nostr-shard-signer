// Putting a backup's list back into the account (#137, option c). The global
// list lives on Evolu's relay, which may be wiped: then identities brought
// over or imported (D9) survive only in backup files, and names and paired
// sites are gone too. /restore can write what the backup has and the live
// list lacks back into the account.

import type { GlobalList, ListedIdentity, Pairing } from './globalListModel';

export interface PutBackPlan {
  /** Identities the live list doesn't have, as the backup knows them. */
  readonly identities: readonly ListedIdentity[];
  /** Sites the backup pairs an identity with that the live list doesn't. */
  readonly pairings: readonly Pairing[];
  /**
   * Derived identities the backup marks "used elsewhere" and the live list
   * doesn't (#273): the mark only ever goes on, so it's put back too (D13).
   */
  readonly marks: readonly { readonly pubkey: string; readonly index: number }[];
}

/**
 * What the backup has and the live list lacks: nothing is removed or renamed.
 * A site the user unpaired (`unpaired`, the live list's deleted pairings) isn't
 * paired again from an older backup (#273).
 */
export function putBackPlan(
  backup: readonly ListedIdentity[],
  live: readonly ListedIdentity[],
  unpaired: readonly Pairing[] = []
): PutBackPlan {
  const liveByPubkey = new Map(live.map((i) => [i.pubkey, i]));
  const identities = backup.filter(
    (i) => !liveByPubkey.has(i.pubkey) && (i.index !== null || i.storedKey !== null)
  );
  const removed = new Set(unpaired.map((p) => `${p.pubkey} ${p.origin}`));
  const pairings = backup.flatMap((i) => {
    const had = new Set(liveByPubkey.get(i.pubkey)?.sites ?? []);
    return i.sites
      .filter((origin) => !had.has(origin) && !removed.has(`${i.pubkey} ${origin}`))
      .map((origin) => ({ pubkey: i.pubkey, origin }));
  });
  const putBack = new Set(identities.map((i) => i.pubkey));
  const marks = backup.flatMap((i) => {
    if (!i.usedElsewhere || i.index === null || i.storedKey !== null) return [];
    const now = liveByPubkey.get(i.pubkey);
    if (!putBack.has(i.pubkey) && (!now || now.usedElsewhere)) return [];
    return [{ pubkey: i.pubkey, index: i.index }];
  });
  return { identities, pairings, marks };
}

export const isEmptyPlan = (plan: PutBackPlan) =>
  plan.identities.length === 0 && plan.pairings.length === 0 && plan.marks.length === 0;

/** Writes the plan into the live list (the caller waits for the sync when closing it). */
export async function applyPutBack(list: GlobalList, plan: PutBackPlan): Promise<void> {
  for (const i of plan.identities) {
    if (i.storedKey) await list.addStored(i.storedKey, i.pubkey, i.createdOn, i.label);
    else if (i.index !== null) await list.addDerived(i.index, i.pubkey, i.createdOn, i.label);
  }
  for (const p of plan.pairings) await list.pair(p.pubkey, p.origin);
  for (const m of plan.marks) await list.markUsedElsewhere(m.pubkey, m.index);
}
