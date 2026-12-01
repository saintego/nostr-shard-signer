// The "Nostr signer or bunker" card under Web3Auth's sheet (#213): its fit is
// decided only once the frame stopped resizing, so it doesn't flip between full
// and compact while the bridge animates the frame's height.
import { expect, test } from '@playwright/test';
import {
  checkFrame,
  type FrameState,
  nextFit,
  STABLE_CHECKS,
} from '../bunker/src/lib/signerCardFit.ts';

const start: FrameState = { lastHeight: 0, stableChecks: 0 };

test('the frame is settled once it has the asked height, or stops changing', () => {
  expect(checkFrame(start, 600, 600).settled).toBe(true);
  // Still growing toward 600: not settled.
  let f = checkFrame(start, 450, 600);
  expect(f.settled).toBe(false);
  f = checkFrame(f, 520, 600);
  expect(f.settled).toBe(false);
  // Capped by the page at 560: settled after STABLE_CHECKS more unchanged checks.
  f = checkFrame(f, 560, 600);
  for (let i = 0; i < STABLE_CHECKS; i++) {
    expect(f.settled).toBe(false);
    f = checkFrame(f, 560, 600);
  }
  expect(f.settled).toBe(true);
});

test('no switch while the frame is still growing: the flip that moved the sheet', () => {
  const tight = { panelHeight: 120, fullHeight: 120, room: 80, hasSigner: true };
  expect(nextFit('full', { ...tight, settled: false })).toBe('full');
  expect(nextFit('full', { ...tight, settled: true })).toBe('compact');
});

test('settled: full, compact or none by room; back to full when it fits', () => {
  const base = { fullHeight: 120, hasSigner: true, settled: true };
  expect(nextFit('full', { ...base, panelHeight: 120, room: 200 })).toBe('full');
  expect(nextFit('compact', { ...base, panelHeight: 70, room: 60 })).toBe('none');
  expect(nextFit('compact', { ...base, panelHeight: 70, room: 130 })).toBe('full');
  // Without a signer button, compact would be an empty strip.
  expect(nextFit('full', { ...base, hasSigner: false, panelHeight: 120, room: 80 })).toBe('none');
});
