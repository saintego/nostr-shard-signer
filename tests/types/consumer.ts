/// <reference types="nostr-shard-signer/window" />
import { API_VERSION, loadNostrBridge } from 'nostr-shard-signer';
import type {
  NostrBridgeAuthState,
  NostrBridgeConfig,
  NostrBridgeEvolustrCapabilities,
  NostrSignedEvent,
} from 'nostr-shard-signer';

const config: NostrBridgeConfig = {
  clientId: 'id',
  layout: 'in-place',
  mountSelector: '#signer',
  theme: 'auto',
  appSettings: true,
};
const version: 1 = API_VERSION;

export async function main(): Promise<void> {
  const bridge = await loadNostrBridge(config);
  await loadNostrBridge();
  const off: () => void = bridge.onAuthChange((s: NostrBridgeAuthState) => console.log(s.pubkey));
  off();
  const apiVersion: number = bridge.apiVersion;
  // The global is typed too, for code that doesn't hold the loader's result.
  const state: NostrBridgeAuthState = NostrBridge.getAuthState();
  // window.nostr is typed by nostr-shard-signer/window.
  const signed: NostrSignedEvent = await window.nostr.signEvent({
    kind: 1,
    created_at: 0,
    tags: [],
    content: '',
  });
  console.log(version, apiVersion, state, signed.sig);
  // Evolustr Signer API.
  const caps: NostrBridgeEvolustrCapabilities = await window.nostr.evolustr.capabilities();
  const wrapKey: string = await window.nostr.evolustr.getWrapKey();
  console.log(caps.appId, caps.ready, wrapKey);

  // The widget's "More" button (#221).
  window.addEventListener('nostr-bridge:app-settings', (e) => {
    const top: number = e.detail.top;
    console.log(top);
  });

  await bridge.openPanel();
  // @ts-expect-error: the page can't choose a tab
  await bridge.openPanel('settings');

  // Light or dark (#168), also later.
  bridge.setTheme('dark');
  // @ts-expect-error: theme is a union
  bridge.setTheme('blue');
  // @ts-expect-error: layout is a union
  loadNostrBridge({ layout: 'sideways' });
  // @ts-expect-error: apiVersion is read-only
  bridge.apiVersion = 2;
}
