// Text of NostrSignerCard, the part under Web3Auth's sign-in panel (English
// defaults, lib/i18n.ts).
import { defineMessages } from '../lib/i18n';

export const nostrSignerCardMessages = defineMessages('nostrSignerCard', {
  or: 'or',
  extension: 'Browser extension',
  bunker: 'Nostr signer or bunker',
  extensionCaption: 'Your own key via Alby, nos2x or another NIP-07 extension',
  bunkerCaption: 'Your own key via Amber, nsecBunker or any NIP-46 bunker',
  poweredBy: 'Powered by nostr-shard-signer',
});
