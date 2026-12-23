import { useState } from 'react';
import { askInPopup, openConfirmPopup } from '../lib/confirmPopup';
import { accessVerdict, grantsOf } from '../lib/grantsModel';
import { groupMessages } from '../lib/groupMessages';
import { levelsOf, PARTS, type PartGroup } from '../lib/groupParts';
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
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import type { Grants } from '../useGrants';
import { grantsSettingMessages } from './GrantsSettingMessages';
import './GrantsSetting.css';
import { GroupGrant } from './GroupGrant';
import { RememberedKinds } from './RememberedKinds';
import { TrustedSiteDetails } from './TrustedSiteDetails';
import { PanelButton } from './PanelButton';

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

const ACCESS: readonly Access[] = ['allow', 'ask', 'deny'];
const UNPACK_ALL_KEY = 'nss_unpack_groups';

const readUnpackAll = () => {
  try {
    return localStorage.getItem(UNPACK_ALL_KEY) === '1';
  } catch {
    return false;
  }
};
const writeUnpackAll = (on: boolean) => {
  try {
    if (on) localStorage.setItem(UNPACK_ALL_KEY, '1');
    else localStorage.removeItem(UNPACK_ALL_KEY);
  } catch {
    // storage blocked: lasts while Settings is open
  }
};

const PART_GROUPS = GROUP_IDS.filter((g): g is PartGroup => !isHostGroup(g));

/**
 * What this site may do (#272, #295): one Allow / Ask / Deny per group, each
 * unpacked on demand into its kinds; logins per host.
 */
export function GrantsSetting({ origin, pubkey, site, grants, popupPrompts }: Props) {
  const m = useMessages(grantsSettingMessages);
  const gm = useMessages(groupMessages);
  const [unpackAll, setUnpackAll] = useState(readUnpackAll);
  const [unpacked, setUnpacked] = useState<ReadonlySet<PartGroup>>(new Set());
  const account = grants.account(pubkey);
  const rows = grantsOf(grants.snapshot.grants, origin, pubkey);
  const now = Date.now();
  const marked = grants.snapshot.sites.some(
    (r) => r.site === origin && r.pubkey === pubkey && r.own
  );

  /** Allowing chats, Marmot or sync on a site that isn't own happens in the popup's question. */
  const allowHere = (group: GroupId) => !(popupPrompts && !account.own && POPUP_GROUPS.has(group));

  /** What Not set does now: asks, learns in a trusted site's first week, or signs. */
  const unsetEffect = (group: GroupId) => {
    const v = accessVerdict(levelTarget(group, 'create'), undefined, account, now, false);
    return v.action === 'learn' ? 'learn' : v.action === 'sign' ? 'sign' : 'ask';
  };

  /** Declared by the app (#286) and not used without a question yet. */
  const used = new Set(
    grants.snapshot.activity
      .filter((a) => a.site === origin && a.pubkey === pubkey && a.group)
      .map((a) => (a.group ?? '').split(':')[0])
  );
  const declaredUnused = (group: GroupId) =>
    grants.declared.some((t) => t.group === group) && !used.has(group);

  /** Every level of the group, and its parts back to the group's setting. */
  const setGroup = (group: PartGroup, access: Access | null) => {
    for (const level of levelsOf(group)) {
      const target = levelTarget(group, level);
      if (access) grants.setAccess(pubkey, target, access);
      else grants.clearAccess(pubkey, target.key);
    }
    for (const { part, levels } of PARTS[group])
      for (const level of levels) {
        const key = `${group}:${level}:${part}`;
        if (rows.has(key)) grants.clearAccess(pubkey, key);
      }
  };
  const setPart = (
    group: PartGroup,
    level: 'create' | 'replace',
    part: string,
    a: Access | null
  ) => {
    const target = { ...levelTarget(group, level), part };
    const key = `${target.key}:${part}`;
    if (a) grants.setAccess(pubkey, { ...target, key }, a);
    else grants.clearAccess(pubkey, key);
  };

  /** A login host's Allow / Ask / Deny. */
  const hostChoice = (target: GrantTarget) => {
    const current = rows.get(target.key)?.access;
    return (
      <div className="grant-choice" key={target.key}>
        <span className="grant-level">{groupName(target, gm)}</span>
        <fieldset className="str-segmented" aria-label={groupName(target, gm)}>
          {ACCESS.map((a) => (
            <PanelButton
              key={a}
              type="button"
              className="str-segment"
              aria-pressed={current === a}
              onClick={() =>
                current === a
                  ? grants.clearAccess(pubkey, target.key)
                  : grants.setAccess(pubkey, target, a)
              }
            >
              {m[a]}
            </PanelButton>
          ))}
        </fieldset>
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
      <p className="str-hint">{m.hint}</p>
      <p className="str-hint">{grants.shared ? m.syncedHint : m.deviceHint}</p>
      {account.kind === 'global' &&
        (account.own ? (
          <div className="str-message str-info">
            {format(marked ? m.ownMarked : m.own, { site })}{' '}
            {marked && (
              <button
                type="button"
                className="str-button str-text str-small"
                onClick={() => grants.markOwn(pubkey, false)}
              >
                {m.undoOwn}
              </button>
            )}
            <TrustedSiteDetails madeHere={!marked} />
          </div>
        ) : (
          <div>
            <button type="button" className="str-button str-outlined str-small" onClick={makeOwn}>
              {format(m.makeOwn, { site })}
            </button>
            <p className="str-hint">{m.makeOwnHint}</p>
            <TrustedSiteDetails />
          </div>
        ))}

      <label className="str-checkbox">
        <input
          type="checkbox"
          checked={unpackAll}
          onChange={(e) => {
            writeUnpackAll(e.target.checked);
            setUnpackAll(e.target.checked);
            setUnpacked(new Set());
          }}
        />
        {m.unpackAll}
      </label>

      {PART_GROUPS.map((group) => (
        <GroupGrant
          key={group}
          group={group}
          rows={rows}
          now={now}
          site={site}
          unsetEffect={unsetEffect(group)}
          allowHere={allowHere(group)}
          declaredUnused={declaredUnused(group)}
          unpacked={unpackAll !== unpacked.has(group)}
          onUnpack={(open) => {
            const next = new Set(unpacked);
            if (open !== unpackAll) next.add(group);
            else next.delete(group);
            setUnpacked(next);
          }}
          onGroup={(a) => setGroup(group, a)}
          onPart={(level, part, a) => setPart(group, level, part, a)}
        />
      ))}
      <p className="str-hint">{m.unusedHint}</p>

      {hosts.length > 0 && (
        <div className="grant-group">
          <h5>{m.logins}</h5>
          {hosts.map(hostChoice)}
        </div>
      )}

      <div className="grant-group">
        <h5>{m.chatSites}</h5>
        <p className="str-hint">{chatSites.length ? chatSites.join(', ') : m.noChatSites}</p>
      </div>

      {devices.length > 0 && (
        <div className="grant-group">
          <h5>{format(m.devices, { site })}</h5>
          <ul className="str-list">
            {devices.map((d) => (
              <li key={d.id} className="str-list-item">
                {new Date(d.at).toLocaleString()}
              </li>
            ))}
          </ul>
          <p className="str-hint">{m.devicesHint}</p>
        </div>
      )}

      <RememberedKinds origin={origin} pubkey={pubkey} />
    </section>
  );
}
