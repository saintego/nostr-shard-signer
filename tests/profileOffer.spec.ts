// Own-clientId sign-in (#202): when the sign-in name and picture are offered.
import { expect, test } from '@playwright/test';
import { profileToOffer } from '../bunker/src/lib/profileOffer.ts';

const google = { name: 'Alice', picture: 'https://x.example/a.png' };

test('offered when the relays answered with no profile, once', () => {
  expect(profileToOffer(google, false, [])).toEqual(google);
  expect(profileToOffer({ name: 'Alice' }, false, [])).toEqual({ name: 'Alice' });
  expect(profileToOffer(google, true, [])).toBeNull();
});

test('not offered when a profile exists, the relays did not answer, or nothing to offer', () => {
  expect(profileToOffer(google, false, [{ kind: 0 }])).toBeNull();
  expect(profileToOffer(google, false, null)).toBeNull();
  expect(profileToOffer({ name: '', picture: '' }, false, [])).toBeNull();
  expect(profileToOffer(undefined, false, [])).toBeNull();
});
