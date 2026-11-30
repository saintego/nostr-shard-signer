// The account's list copy on the relays (#147), as an opened account uses it:
// restoring a lost list, keeping the copy alive, and writing it after a change.
// Fixes from #156:
// - a lost list is restored only from a read of every relay: the newest copy
//   may sit on a slower relay, and a stale one restored then republished as
//   the newest would undo later changes everywhere;
// - a written copy counts only once at least two relays took it; otherwise
//   it's marked pending on this device and written at the next sign-in;
// - "used elsewhere" (D13) survives the copy.

import type { Event, Filter } from 'nostr-tools';
import { copyPending, setCopyPending } from './copyPending';
import type { GlobalList, ListedIdentity } from './globalListModel';
import {
  buildListCopy,
  type ListCopy,
  listCopyFilter,
  listCopyOf,
  listedFromCopy,
  readListCopy,
} from './listCopy';

export interface CopyDeps {
  readonly query: (filter: Filter) => Promise<Event[] | null>;
  readonly queryAll?: (filter: Filter) => Promise<Event[] | null>;
  readonly publish: (events: Event[]) => Promise<void>;
  /** Publishes one event and says whether at least two relays took it (#156). Default: `publish`, trusted. */
  readonly publishChecked?: (event: Event) => Promise<boolean>;
  readonly scope?: 'site';
}

export interface AccountCopy {
  /** The identities to open with: the list's, or restored from the copy. */
  readonly opened: readonly ListedIdentity[];
  /** The list was empty and came back from the copy. */
  readonly restored: boolean;
  /** A copy exists on the relays: the account isn't new (#136). */
  readonly found: boolean;
  /** Writes the copy of `current`, after a change; from a synced list only. */
  readonly save: (current: readonly ListedIdentity[]) => Promise<void>;
}

/** Puts a copy's identities back into the (synced, empty) list, "used elsewhere" included. */
async function restoreInto(list: GlobalList, copy: ListCopy, origin: string) {
  for (const i of copy.identities) {
    await list.addDerived(i.index, i.pubkey, i.createdOn ?? origin, i.label);
    for (const site of i.sites) await list.pair(i.pubkey, site);
    if (i.usedElsewhere) await list.markUsedElsewhere(i.pubkey, i.index);
  }
}

interface OpenArgs {
  readonly root: Uint8Array;
  readonly counterPub: string;
  readonly list: GlobalList;
  readonly rows: readonly ListedIdentity[];
  /** The list synced (or sync is off on purpose). */
  readonly complete: boolean;
  /** The copy as the quick read found it (quorum), read with the rest of the account. */
  readonly quick: Event[] | null;
  readonly origin: string;
  readonly now: () => number;
  readonly deps: CopyDeps;
}

type Read = Awaited<ReturnType<typeof readListCopy>>;

/** The quick read's copy, and for a lost list the newest copy across every relay (#156). */
async function readCopies(a: OpenArgs): Promise<{ readonly quick: Read; readonly full: Read }> {
  const quick = await readListCopy(a.quick ?? [], a.root, a.counterPub);
  if (a.rows.length > 0) return { quick, full: null };
  // Nothing found already waited for every relay (#153): no second read, so a
  // new account's first sign-in isn't slower. Something found may be stale.
  if (a.quick !== null && a.quick.length === 0) return { quick, full: null };
  const all = await (a.deps.queryAll ?? a.deps.query)(listCopyFilter(a.counterPub));
  return { quick, full: await readListCopy(all ?? [], a.root, a.counterPub) };
}

/** Publishes the copy; true once at least two relays took it. */
const publishCopy = async (deps: CopyDeps, event: Event): Promise<boolean> => {
  if (deps.publishChecked) return deps.publishChecked(event);
  await deps.publish([event]);
  return true;
};

/** The identities to open with: the list's, or a lost list's from the copy (into Evolu once synced). */
async function opening(a: OpenArgs, copied: Read): Promise<readonly ListedIdentity[]> {
  if (a.rows.length > 0 || !copied || copied.copy.identities.length === 0) return a.rows;
  if (!a.complete) return listedFromCopy(copied.copy);
  await restoreInto(a.list, copied.copy, a.origin);
  return a.list.load();
}

export async function openAccountCopy(a: OpenArgs): Promise<AccountCopy> {
  const { quick, full } = await readCopies(a);
  const copied = a.rows.length === 0 ? full : quick;
  const restored = a.rows.length === 0 && (copied?.copy.identities.length ?? 0) > 0;
  const opened = await opening(a, copied);

  let copyAt = Math.max(quick?.event.created_at ?? 0, full?.event.created_at ?? 0);
  const save = async (current: readonly ListedIdentity[]) => {
    if (!a.complete) return;
    const event = await buildListCopy(a.root, listCopyOf(current), Math.max(a.now(), copyAt + 1));
    if (!event) return;
    copyAt = event.created_at;
    setCopyPending(a.counterPub, !(await publishCopy(a.deps, event)));
  };

  // Kept alive like markers: re-sent unchanged (relays keep a newer one).
  if (quick && !restored && a.deps.scope !== 'site')
    void a.deps.publish([quick.event]).catch(() => {});
  // Written once for a list without one, and again when the last write didn't reach the relays.
  const missing = !copied && a.quick !== null;
  if (a.complete && a.rows.length > 0 && (missing || copyPending(a.counterPub)))
    void save(a.rows).catch(() => {});

  return { opened, restored, found: (quick ?? full) !== null, save };
}
