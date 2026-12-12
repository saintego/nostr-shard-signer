import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';
import type { useProfileForm } from './useProfileForm';

interface Props {
  /** Kept by the panel, so edits survive a look at another tab. */
  readonly form: ReturnType<typeof useProfileForm>;
  /** The identity's profile is still being read from the relays. */
  readonly loading: boolean;
}

/** The profile panel's form for the public profile. */
export function ProfileTab({ form, loading }: Props) {
  const m = useMessages(profileModalMessages);
  return (
    <div className="tab-content">
      {loading && <p className="str-loading">{m.loadingProfile}</p>}
      <div className="str-field">
        <label className="str-label" htmlFor="pm-name">
          {m.displayName}
        </label>
        <input
          className="str-input"
          id="pm-name"
          type="text"
          value={form.profile.name}
          onChange={(e) => form.edit({ name: e.target.value })}
          placeholder="Satoshi"
        />
      </div>
      <div className="str-field">
        <label className="str-label" htmlFor="pm-picture">
          {m.avatarUrl}
        </label>
        <input
          className="str-input"
          id="pm-picture"
          type="url"
          value={form.profile.picture}
          onChange={(e) => form.edit({ picture: e.target.value })}
          placeholder="https://…"
        />
      </div>
      <div className="str-field">
        <label className="str-label" htmlFor="pm-about">
          {m.about}
        </label>
        <textarea
          className="str-input"
          id="pm-about"
          rows={2}
          value={form.profile.about}
          onChange={(e) => form.edit({ about: e.target.value })}
          placeholder={m.aboutExample}
        />
      </div>
      <div className="str-field">
        <label className="str-label" htmlFor="pm-lud16">
          {m.lightning}
        </label>
        <input
          className="str-input"
          id="pm-lud16"
          type="email"
          value={form.profile.lud16}
          onChange={(e) => form.edit({ lud16: e.target.value })}
          placeholder="user@wallet.example"
        />
      </div>
      <div className="modal-actions">
        {form.message && <span className="save-msg">{form.message}</span>}
        <button
          type="button"
          className="str-button str-filled"
          onClick={form.save}
          disabled={form.saving || loading}
        >
          {form.saving ? m.saving : m.save}
        </button>
      </div>
    </div>
  );
}
