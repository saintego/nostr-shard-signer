// "Not every relay answered" from Evolustr (#177): since evolustr #64 a relay
// that keeps refusing (auth-required, rate-limited) blocks a first setup, as
// it may hold the vault. The relays are the user's own, so the message names
// the ones that don't answer: the user can remove them in Settings. Since
// evolustr #70 the error lists them with their CLOSED reason (`relays`);
// without it the signer probes them.

import type { UnansweredRelay } from '@evolustr/core';
import { evolustrSettingsMessages } from '../components/EvolustrSettingsMessages';
import { format, type Locale, messagesFor } from './i18n';
import { silentRelays } from './relayPublish';

const NOT_EVERY_RELAY = /not every relay answered/i;

type Messages = typeof evolustrSettingsMessages.en;

/** One relay, with why it didn't answer in plain words (NIP-01 CLOSED prefixes). */
function describe(r: UnansweredRelay, m: Messages): string {
  const prefix = r.reason?.split(':')[0]?.trim();
  const text =
    prefix === 'auth-required'
      ? m.relayAsksLogin
      : prefix === 'restricted'
        ? m.relayRestricted
        : prefix === 'rate-limited'
          ? m.relayBusy
          : m.relayNoAnswer;
  return format(text, { relay: r.url });
}

/** The relays an Evolustr error names (evolustr #70), checked; empty when it names none. */
export function unansweredRelays(error: unknown): UnansweredRelay[] {
  const relays = (error as { relays?: unknown } | null)?.relays;
  if (!Array.isArray(relays)) return [];
  return relays.flatMap((r: { url?: unknown; reason?: unknown }) =>
    typeof r?.url === 'string'
      ? [typeof r.reason === 'string' ? { url: r.url, reason: r.reason } : { url: r.url }]
      : []
  );
}

/** `message`, with the silent relays named when it's Evolustr's "Not every relay answered". */
export async function explainRelayError(
  message: string,
  relays: readonly string[],
  locale: Locale = 'en',
  probe: (relays: readonly string[]) => Promise<string[]> = silentRelays,
  named: readonly UnansweredRelay[] = []
): Promise<string> {
  if (!NOT_EVERY_RELAY.test(message)) return message;
  const m = messagesFor(evolustrSettingsMessages, locale);
  if (named.length > 0) return `${named.map((r) => describe(r, m)).join(' ')} ${m.relaysWhatToDo}`;
  const silent = await probe(relays).catch(() => []);
  if (silent.length === 0) return message;
  return `${message}. ${format(m.relaysSilent, { relays: silent.join(', ') })}`;
}
