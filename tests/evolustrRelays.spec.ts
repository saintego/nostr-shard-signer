// "Not every relay answered" names the relays that keep refusing (#177).
import { expect, test } from '@playwright/test';
import { explainRelayError } from '../bunker/src/lib/evolustrRelays';

const RELAYS = ['wss://a.example', 'wss://auth.example'];

test("the relays that don't answer are named, with what to do", async () => {
  const text = await explainRelayError('Not every relay answered', RELAYS, 'en', async () => [
    'wss://auth.example',
  ]);
  expect(text).toBe(
    'Not every relay answered. wss://auth.example didn’t answer. Remove it from your relays in Settings, or try again later.'
  );
});

test('other errors, or every relay answering now, keep the message as it was', async () => {
  const none = async () => [];
  expect(await explainRelayError('Passkey cancelled', RELAYS, 'en', none)).toBe(
    'Passkey cancelled'
  );
  expect(await explainRelayError('Not every relay answered', RELAYS, 'en', none)).toBe(
    'Not every relay answered'
  );
});
