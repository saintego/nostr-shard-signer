// Where a global sign-in reads and writes (relays, Evolu): the same for the
// sign-in window and the widget (#122). Writes run in the background (#110).

import type { Event } from 'nostr-tools';
import type { BackgroundWrites } from './backgroundWrites';
import { openEnvelopeCopies } from './envelopeStore';
import { forgetSiteGrants } from './forgetSite';
import { openGlobalList } from './globalList';
import type { FlowDeps } from './popupFlow';
import { published, publishToSignerRelaysWithResults, queryRelays } from './relayPublish';

/** How long Evolu may take to sync on "Try again" (#227): a phone can be slow to open it. */
const PATIENT_SYNC_MS = 10000;
/** How long a read waits for every relay on "Try again" (#227). */
const PATIENT_READ_MS = 8000;

/**
 * `patient`: "Try again" after a check that didn't hear from every place
 * (#227): Evolu gets PATIENT_SYNC_MS to sync, and reads wait for every relay.
 */
export const flowDeps = (
  writes: BackgroundWrites<Event>,
  markerAddress?: string,
  patient = false
): FlowDeps => ({
  openList: (root, options) =>
    openGlobalList(root, patient ? { syncMs: PATIENT_SYNC_MS, ...options } : options),
  openCopies: (owner, options) =>
    openEnvelopeCopies(owner, patient ? { syncMs: PATIENT_SYNC_MS, ...options } : options),
  query: (filter) =>
    patient
      ? queryRelays(filter, undefined, { all: true, maxMs: PATIENT_READ_MS })
      : queryRelays(filter),
  queryAll: (filter) => queryRelays(filter, undefined, { all: true }), // before counter writes (#140)
  publish: writes.publish,
  // The list's copy (#156): its write is checked, and still runs in the background.
  publishChecked: (event) => {
    const checked = publishToSignerRelaysWithResults([event]).then((r) => published(r, event.id));
    writes.track(checked);
    return checked;
  },
  defer: writes.track,
  forgetGrants: forgetSiteGrants,
  ...(markerAddress ? { markerAddress } : {}),
});
