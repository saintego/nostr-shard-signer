// The widget shows the newest profile, not the first relay's answer (#198).
import { expect, test } from '@playwright/test';
import { newestProfile } from '../bunker/src/lib/nostr.ts';

const ev = (created_at: number, content: unknown) => ({
  created_at,
  content: typeof content === 'string' ? content : JSON.stringify(content),
});

test('the newest version wins, whatever the order', () => {
  const old = ev(100, { name: 'Trip' });
  const current = ev(200, { name: 'Trip', picture: 'https://x.example/a.png', about: 'Hi' });
  expect(newestProfile([old, current])).toEqual({
    name: 'Trip',
    picture: 'https://x.example/a.png',
    about: 'Hi',
  });
  expect(newestProfile([current, old])?.about).toBe('Hi');
});

test('unreadable content is skipped; nothing readable gives null', () => {
  expect(newestProfile([ev(100, { name: 'A' }), ev(300, 'not json'), ev(200, '[1]')])).toEqual({
    name: 'A',
  });
  expect(newestProfile([ev(1, 'x')])).toBeNull();
  expect(newestProfile([])).toBeNull();
});
