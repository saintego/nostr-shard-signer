import { askInPopup, openConfirmPopup } from '../lib/confirmPopup';
import { groupMessages } from '../lib/groupMessages';
import {
  type Access,
  GROUP_IDS,
  type GrantTarget,
  type GroupId,
  isHostGroup,
  levelTarget,
  parseGrantKey,
  POPUP_GROUPS,
} from '../lib/groups';
import { groupName } from '../lib/groupText';
import { ALLOWED_BY_DEFAULT, grantsOf } from '../lib/grantsModel';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { Grants } from '../useGrants';
import { grantsSettingMessages } from './GrantsSettingMessages';
import './GrantsSetting.css';
import { RememberedKinds } from './RememberedKinds';
import { TrustedSiteDetails } from './TrustedSiteDetails';

interface Props {
  /** The host page. */
  readonly origin: string;
  /** The identity in use on this site. */
  readonly pubkey: string;
  readonly site: string;
  readonly grants: Grants;
  /** Shared sign-in: sensitive choices go through the signer's popup (#62). */
  readonly popupPrompts: boolean;
}

/** The levels Settings offers per group; the others always ask (#272 section 4). */
const LEVELS: Record<
  Exclude<GroupId, 'relayLogin' | 'webLogin'>,
  readonly ('create' | 'replace')[]
> = {
  posting: ['create', 'replace'],
  lists: ['create', 'replace'],
  chats: ['create'],
  marmot: ['create'],
  sync: ['create'],
  profile: ['create', 'replace'],
  uploads: ['create', 'replace'],
};

const ACCESS: readonly Access[] = ['allow', 'ask', 'deny'];

/** What this site may do, per group and level (#272): Allow, Ask or Deny. */
export function GrantsSetting({ origin, pubkey, site, grants, popupPrompts }: Props) {
  const m = useMessages(grantsSettingMessages);
  const gm = useMessages(groupMessages);
  const account = grants.account(pubkey);
  const rows = grantsOf(grants.snapshot.grants, origin, pubkey);
  const marked = grants.snapshot.sites.some(
    (r) => r.site === origin && r.pubkey === pubkey && r.own
  );

  /** Allowing chats, Marmot or sync on a site that isn't own happens in the popup's question. */
  const allowHere = (target: GrantTarget) =>
    !(popupPrompts && !account.own && POPUP_GROUPS.has(target.group));

  const choice = (target: GrantTarget) => {
    const current = rows.get(target.key)?.access;
    return (
      <div className="grant-choice" key={target.key}>
        <span className="grant-level">
          {isHostGroup(target.group) ? groupName(target, gm) : gm[target.level]}
        </span>
        <fieldset className="np-segmented">
          {ACCESS.filter((a) => a !== 'allow' || allowHere(target) || current === 'allow').map(
            (a) => (
              <button
                key={a}
                type="button"
                className="np-segment"
                aria-pressed={current === a}
                onClick={() =>
                  current === a
                    ? grants.clearAccess(pubkey, target.key)
                    : grants.setAccess(pubkey, target, a)
                }
              >
                {m[a]}
              </button>
            )
          )}
        </fieldset>
        {current === undefined && (
          <span className="np-hint">
            {ALLOWED_BY_DEFAULT.has(target.key) ? m.allowedByDefault : m.notSet}
          </span>
        )}
      </div>
    );
  };

  // "Trust this site": only from the signer's own window (#272).
  const makeOwn = () => {
    openConfirmPopup(); // in this click
    void askInPopup({ kind: 'own-site', origin }).then(
      (a) => {
        if (a === 'approve') grants.markOwn(pubkey, true);
      },
      () => {}
    );
  };

  const hosts = [...rows.keys()]
    .map(parseGrantKey)
    .filter((t): t is GrantTarget => !!t && isHostGroup(t.group));
  const devices = grants.snapshot.activity.filter(
    (a) => a.site === origin && a.pubkey === pubkey && a.kind === 450
  );
  const chatSites = grants.alsoReading(pubkey);

  return (
    <section className="settings-section grants-setting">
      <h4>{format(m.title, { site })}</h4>
      <p className="np-hint">{m.hint}</p>
      <p className="np-hint">{grants.shared ? m.syncedHint : m.deviceHint}</p>
      {account.kind === 'global' &&
        (account.own ? (
          <div className="np-message np-info">
            {format(marked ? m.ownMarked : m.own, { site })}{' '}
            {marked && (
              <button
                type="button"
                className="np-button np-text np-small"
                onClick={() => grants.markOwn(pubkey, false)}
              >
                {m.undoOwn}
              </button>
            )}
            <TrustedSiteDetails madeHere={!marked} />
          </div>
        ) : (
          <div>
            <button type="button" className="np-button np-outlined np-small" onClick={makeOwn}>
              {format(m.makeOwn, { site })}
            </button>
            <p className="np-hint">{m.makeOwnHint}</p>
            <TrustedSiteDetails />
          </div>
        ))}

      {GROUP_IDS.filter((g) => !isHostGroup(g)).map((group) => {
        const levels = LEVELS[group as keyof typeof LEVELS];
        return (
          <div key={group} className="grant-group">
            <h5>{gm[group]}</h5>
            {levels.map((level) => choice(levelTarget(group, level)))}
            {!allowHere(levelTarget(group, 'create')) && (
              <p className="np-hint">{format(m.allowInPrompt, { site })}</p>
            )}
          </div>
        );
      })}

      {hosts.length > 0 && (
        <div className="grant-group">
          <h5>{m.logins}</h5>
          {hosts.map(choice)}
        </div>
      )}

      <div className="grant-group">
        <h5>{m.chatSites}</h5>
        <p className="np-hint">{chatSites.length ? chatSites.join(', ') : m.noChatSites}</p>
      </div>

      {devices.length > 0 && (
        <div className="grant-group">
          <h5>{format(m.devices, { site })}</h5>
          <ul className="np-list">
            {devices.map((d) => (
              <li key={d.id} className="np-list-item">
                {new Date(d.at).toLocaleString()}
              </li>
            ))}
          </ul>
          <p className="np-hint">{m.devicesHint}</p>
        </div>
      )}

      <RememberedKinds origin={origin} pubkey={pubkey} />

      <label className="np-checkbox">
        <input
          type="checkbox"
          checked={grants.advanced}
          onChange={(e) => grants.setAdvanced(e.target.checked)}
        />
        {m.advanced}
      </label>
      <p className="np-hint">{m.advancedHint}</p>
    </section>
  );
}
