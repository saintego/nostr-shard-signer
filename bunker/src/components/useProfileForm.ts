import { useEffect, useRef, useState } from 'react';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { UserProfile } from '../types';
import { profileModalMessages } from './ProfileModalMessages';

const fieldsOf = (profile: UserProfile) => ({
  name: profile.name ?? '',
  picture: profile.picture ?? '',
  about: profile.about ?? '',
  lud16: profile.lud16 ?? '',
});

/** The profile form's fields, and publishing them. */
export function useProfileForm(
  saved: UserProfile,
  onSave: (profile: UserProfile) => Promise<void>
) {
  const m = useMessages(profileModalMessages);
  const [profile, setProfile] = useState(() => fieldsOf(saved));
  // The profile arrives from the relays after the panel opens, or changes
  // with the identity: fill the form then, unless the user started editing.
  const edited = useRef(false);
  useEffect(() => {
    if (!edited.current) setProfile(fieldsOf(saved));
  }, [saved]);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');
  const messageTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(messageTimer.current), []);

  const edit = (change: Partial<typeof profile>) => {
    edited.current = true;
    setProfile((p) => ({ ...p, ...change }));
  };

  const save = async () => {
    setSaving(true);
    setMessage('');
    clearTimeout(messageTimer.current);
    try {
      await onSave(profile);
      setMessage(m.saved);
    } catch (e) {
      setMessage(format(m.saveFailed, { reason: (e as Error).message }));
    } finally {
      setSaving(false);
      messageTimer.current = setTimeout(() => setMessage(''), 2500);
    }
  };

  return { profile, edit, save, saving, message };
}
