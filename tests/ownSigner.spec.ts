// The address of a user's own signer (#72), as the widget checks it.
import { expect, test } from '@playwright/test';
import { parseSignerAddress, signerAddress } from '../bunker/src/lib/ownSigner';

const CURRENT = 'https://signer.shardsigner.com/signer.html?parentOrigin=https%3A%2F%2Fa.example';

test('a bare host becomes an https address; paths keep, trailing slash, query and fragment go', () => {
  expect(parseSignerAddress('signer.me', CURRENT)).toEqual({
    ok: true,
    value: 'https://signer.me',
  });
  expect(parseSignerAddress(' https://me.example/signer/?x=1#y ', CURRENT)).toEqual({
    ok: true,
    value: 'https://me.example/signer',
  });
  expect(parseSignerAddress('http://localhost:5173/nostr-shard-signer', CURRENT)).toEqual({
    ok: true,
    value: 'http://localhost:5173/nostr-shard-signer',
  });
});

test('refused: plain http elsewhere, other schemes, credentials, no dot, too long, this signer', () => {
  expect(parseSignerAddress('http://signer.me', CURRENT)).toEqual({
    ok: false,
    error: 'not-https',
  });
  expect(parseSignerAddress('javascript:alert(1)', CURRENT)).toMatchObject({ ok: false });
  expect(parseSignerAddress('ftp://signer.me', CURRENT)).toEqual({ ok: false, error: 'not-https' });
  expect(parseSignerAddress('https://u:p@signer.me', CURRENT)).toEqual({
    ok: false,
    error: 'invalid',
  });
  expect(parseSignerAddress('signer', CURRENT)).toEqual({ ok: false, error: 'invalid' });
  expect(parseSignerAddress('', CURRENT)).toEqual({ ok: false, error: 'invalid' });
  expect(parseSignerAddress(`https://${'a'.repeat(200)}.me`, CURRENT)).toEqual({
    ok: false,
    error: 'invalid',
  });
  expect(parseSignerAddress('signer.shardsigner.com/', CURRENT)).toEqual({
    ok: false,
    error: 'same',
  });
});

test("this signer's address is the folder signer.html is in", () => {
  expect(signerAddress(CURRENT)).toBe('https://signer.shardsigner.com');
  expect(signerAddress('https://x.example/nostr-shard-signer/signer.html?a=1')).toBe(
    'https://x.example/nostr-shard-signer'
  );
});
