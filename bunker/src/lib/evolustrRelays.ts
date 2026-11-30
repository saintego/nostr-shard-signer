// "Not every relay answered" from Evolustr (#177): since evolustr #64 a relay
// that keeps refusing (auth-required, rate-limited) blocks a first setup, as
// it may hold the vault. The relays are the user's own, so the message names
// the ones that don't answer: the user can remove them in Settings.

import { evolustrSettingsMessages } from '../components/EvolustrSettingsMessages';
import { format, type Locale, messagesFor } from './i18n';
import { silentRelays } from './relayPublish';

const NOT_EVERY_RELAY = /not every relay answered/i;

/** `message`, with the silent relays named when it's Evolustr's "Not every relay answered". */
export async function explainRelayError(
  message: string,
  relays: readonly string[],
  locale: Locale = 'en',
  probe: (relays: readonly string[]) => Promise<string[]> = silentRelays
): Promise<string> {
  if (!NOT_EVERY_RELAY.test(message)) return message;
  const silent = await probe(relays).catch(() => []);
  if (silent.length === 0) return message;
  const m = messagesFor(evolustrSettingsMessages, locale);
  return `${message}. ${format(m.relaysSilent, { relays: silent.join(', ') })}`;
}
