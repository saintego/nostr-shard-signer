// Evolustr's signerKey (#154): fixed on the hosted signer, whatever its origin.
import { expect, test } from '@playwright/test';
import { HOSTED_SIGNER_KEY, signerKeyFor } from '../bunker/src/lib/signerKey';

test('the hosted signer uses the constant; another origin its own, or its setting', () => {
  expect(HOSTED_SIGNER_KEY).toBe('https://signer.shardsigner.com');
  expect(signerKeyFor('https://signer.shardsigner.com', '')).toBe(HOSTED_SIGNER_KEY);
  // A setting can't move the hosted signer off its constant.
  expect(signerKeyFor('https://signer.shardsigner.com', 'https://other.example')).toBe(
    HOSTED_SIGNER_KEY
  );
  expect(signerKeyFor('https://my-signer.example', '')).toBe('https://my-signer.example');
  expect(signerKeyFor('https://backup.my-signer.example', 'https://my-signer.example')).toBe(
    'https://my-signer.example'
  );
  // The old address isn't the hosted signer any more (no migration, #154).
  expect(signerKeyFor('https://saintego.github.io', '')).toBe('https://saintego.github.io');
});
