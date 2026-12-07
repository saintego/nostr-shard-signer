// Settings kept in localStorage: publish relays, and what a site may sign without asking.
import { useCallback, useState } from 'react';
import { loadAutoApproveKinds } from './lib/approval';
import { DEFAULT_PUBLISH_RELAYS } from './lib/nostr';

export function useSignerSettings(parentOrigin: string) {
  const [publishRelays, setPublishRelays] = useState<string[]>(() => {
    try {
      const s = localStorage.getItem('nostr_signer_relays');
      return s ? (JSON.parse(s) as string[]) : DEFAULT_PUBLISH_RELAYS;
    } catch (_) {
      return DEFAULT_PUBLISH_RELAYS;
    }
  });
  // Per host site, for kinds the signer has no group for. Set by the old
  // per-kind settings, which permission groups replaced (#295): read only.
  const [autoApproveKinds] = useState<Set<number>>(() => loadAutoApproveKinds(parentOrigin));

  const handleRelaysChange = useCallback((relays: string[]) => {
    setPublishRelays(relays);
    localStorage.setItem('nostr_signer_relays', JSON.stringify(relays));
  }, []);

  return { publishRelays, autoApproveKinds, handleRelaysChange };
}
