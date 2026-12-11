/**
 * Configuration from the Function's app settings, set by the organisation's own administrator.
 * The control plane's keys are not configuration: they are built into the release
 * (src/release/platform-keys.ts, PROTOCOL.md §9.1).
 *
 * KS_TENANT, KS_ENFORCER           ids at the control plane (must match the commands). Not needed
 *                                  with KS_PAIRING_CODE: the connector then pairs itself (self-pair.ts)
 * KS_PAIRING_CODE                  one-time pairing code from the control plane (install button)
 * KS_MODE                          report-only (default) | enforce
 * KS_PLATFORM_MAX_LEVEL            0–3, default 1
 * KS_REQUIRE_TWO_FOR_LOCKDOWN      true (default) | false
 * KS_CONTROLLER_KEYS               controller public keys, base64url SPKI, comma-separated.
 *                                  Interim until the setup page (§9.5) enrolls controllers.
 * KS_REQUESTER_KEYS                public keys of the system people ask for a travel exception from
 *                                  (a workplace app), base64url SPKI, comma-separated (PROTOCOL.md §1.2).
 *                                  Without it no travel exception is granted without two controllers
 * KS_TRAVEL_COUNTRIES              travel countries approved in advance (ISO codes, comma-separated):
 *                                  a travel exception to one of them needs no controller. Empty by default
 * KS_ALLOWED_ONLY                  off (default) | report-only | on: the policy "Kill-Switch allowed
 *                                  countries only" blocks sign-in from outside KS_ALLOWED_COUNTRIES,
 *                                  except for travel exceptions and break-glass (travel.ts)
 * KS_SETUP                         create (default) | off. Find the Kill-Switch groups and policies by
 *                                  name, and create what is missing (setup.ts, templates.ts)
 * KS_LEVEL1_GROUP_ID, KS_LEVEL2_GROUP_ID
 *                                  Entra object ids of the Kill-Switch groups (optional: setup finds or
 *                                  creates them; a set id wins)
 * KS_TENANT_LEVEL1_POLICY_IDS, KS_TENANT_LEVEL2_POLICY_IDS, KS_TENANT_LEVEL3_POLICY_IDS
 *                                  Conditional Access policy ids switched on for organisation-wide
 *                                  levels 1, 2 and 3, comma-separated (optional, as the groups)
 * KS_TENANT_LEVEL2_BLOCK_CONSENT   true (default) | false: organisation-wide level 2 also switches
 *                                  off users' consent to apps
 * KS_DEFENDER_ISOLATE              false (default) | true: user level 2 also isolates the user's
 *                                  devices in Microsoft Defender
 * KS_LOCKDOWN_EXCLUDE_USER_IDS     accounts excluded from the lockdown policy setup creates, besides
 *                                  the break-glass accounts (optional)
 * KS_ALLOWED_COUNTRIES             countries the organisation works from (ISO codes, comma-separated,
 *                                  e.g. DK). Never blocked; without it no country can be blocked
 *                                  (PROTOCOL.md §1.1)
 * KS_BREAK_GLASS_USER_IDS          break-glass accounts' object ids, comma-separated. Never targeted;
 *                                  a policy is only switched on if it excludes all of them.
 * KS_STATE_ENDPOINT                https://<account>.table.core.windows.net
 * KS_CONTROL_PLANE_URL             https://…/api of the control plane (optional). Needs KS_ENFORCER_KEY.
 * KS_ENFORCER_KEY                  the enforcer's own key in the organisation's Key Vault,
 *                                  https://<vault>.vault.azure.net/keys/<name>/<version>; signs pairing
 *                                  and status requests (PROTOCOL.md §6, §9.4)
 * KS_COMMANDS_BLOB_URL             pilot before the control plane: a blob with signed commands,
 *                                  read with the managed identity
 * KS_COMMANDS_FILE                 local runs only: a JSON file of signed commands
 */
import type { KeyObject } from 'node:crypto';
import { kidOf, publicKeyFrom, type EnforcerConfig, type Level } from '../protocol/index.ts';
import { PLATFORM_KEYS } from '../release/platform-keys.ts';
import { isGuid } from './graph.ts';
import type { Mode } from './cycle.ts';

export interface ConnectorSettings {
  config: EnforcerConfig;
  mode: Mode;
  setup: 'create' | 'off';
  level1GroupId?: string;
  level2GroupId?: string;
  tenantLevel1PolicyIds: string[];
  tenantLevel2PolicyIds: string[];
  tenantLevel3PolicyIds: string[];
  consentAtLevel2: boolean;
  defenderIsolate: boolean;
  lockdownExcludeUserIds: string[];
  breakGlassUserIds: string[];
  allowedOnly: 'off' | 'report-only' | 'on';
  stateEndpoint?: string;
  controlPlaneUrl?: string;
  enforcerKeyUrl?: string;
  commandsFile?: string;
  commandsBlobUrl?: string;
}

const ID = /^[A-Za-z0-9_-]{1,80}$/;

function keyMap(list: readonly string[], what: string): Map<string, KeyObject> {
  const m = new Map<string, KeyObject>();
  for (const s of list) {
    let k: KeyObject;
    try {
      k = publicKeyFrom(s);
    } catch {
      throw new Error(`${what}: not a P-256 public key`);
    }
    m.set(kidOf(k), k);
  }
  return m;
}

export function loadSettings(env: NodeJS.ProcessEnv, platformKeys: readonly string[] = PLATFORM_KEYS): ConnectorSettings {
  const need = (name: string): string => {
    const v = env[name]?.trim();
    if (!v) throw new Error(`missing setting ${name}`);
    return v;
  };
  const tenant = need('KS_TENANT');
  const enforcer = need('KS_ENFORCER');
  if (!ID.test(tenant) || !ID.test(enforcer)) throw new Error('KS_TENANT / KS_ENFORCER: bad id');

  const modeRaw = env.KS_MODE?.trim() || 'report-only';
  if (modeRaw !== 'report-only' && modeRaw !== 'enforce') throw new Error('KS_MODE: report-only or enforce');

  const maxRaw = env.KS_PLATFORM_MAX_LEVEL?.trim() || '1';
  if (!/^[0-3]$/.test(maxRaw)) throw new Error('KS_PLATFORM_MAX_LEVEL: 0–3');

  const twoRaw = env.KS_REQUIRE_TWO_FOR_LOCKDOWN?.trim() || 'true';
  if (twoRaw !== 'true' && twoRaw !== 'false') throw new Error('KS_REQUIRE_TWO_FOR_LOCKDOWN: true or false');

  const controllers = (env.KS_CONTROLLER_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const controllerKeys = keyMap(controllers, 'KS_CONTROLLER_KEYS');
  const pk = keyMap(platformKeys, 'platform key');
  for (const kid of controllerKeys.keys()) if (pk.has(kid)) throw new Error('a controller key cannot be a platform key');
  const requesters = (env.KS_REQUESTER_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const requesterKeys = keyMap(requesters, 'KS_REQUESTER_KEYS');
  for (const kid of requesterKeys.keys()) {
    if (pk.has(kid) || controllerKeys.has(kid)) throw new Error('a requester key cannot be a platform or controller key');
  }

  const group = (name: string): string | undefined => {
    const v = env[name]?.trim();
    if (!v) return undefined;
    if (!isGuid(v)) throw new Error(`${name}: not an object id`);
    return v.toLowerCase();
  };
  const level1GroupId = group('KS_LEVEL1_GROUP_ID');
  const level2GroupId = group('KS_LEVEL2_GROUP_ID');
  const setupRaw = env.KS_SETUP?.trim() || 'create';
  if (setupRaw !== 'create' && setupRaw !== 'off') throw new Error('KS_SETUP: create or off');
  if (setupRaw === 'off' && !level1GroupId) throw new Error('KS_LEVEL1_GROUP_ID is required with KS_SETUP=off');
  const bool = (name: string, def: boolean): boolean => {
    const v = env[name]?.trim() || String(def);
    if (v !== 'true' && v !== 'false') throw new Error(`${name}: true or false`);
    return v === 'true';
  };

  const guids = (name: string): string[] => {
    const list = (env[name] ?? '').split(',').map((x) => x.trim()).filter(Boolean);
    for (const x of list) if (!isGuid(x)) throw new Error(`${name}: not an object id`);
    return [...new Set(list.map((x) => x.toLowerCase()))];
  };
  const tenantLevel1PolicyIds = guids('KS_TENANT_LEVEL1_POLICY_IDS');
  const tenantLevel2PolicyIds = guids('KS_TENANT_LEVEL2_POLICY_IDS');
  const tenantLevel3PolicyIds = guids('KS_TENANT_LEVEL3_POLICY_IDS');
  const breakGlassUserIds = guids('KS_BREAK_GLASS_USER_IDS');
  const lockdownExcludeUserIds = guids('KS_LOCKDOWN_EXCLUDE_USER_IDS');
  if ((tenantLevel1PolicyIds.length || tenantLevel2PolicyIds.length || tenantLevel3PolicyIds.length) && !breakGlassUserIds.length) {
    throw new Error('KS_BREAK_GLASS_USER_IDS: at least one break-glass account is required with organisation-wide policies');
  }

  const allowedCountries = (env.KS_ALLOWED_COUNTRIES ?? '').split(',').map((x) => x.trim().toUpperCase()).filter(Boolean);
  for (const c of allowedCountries) if (!/^[A-Z]{2}$/.test(c)) throw new Error('KS_ALLOWED_COUNTRIES: two-letter country codes, comma-separated');
  const travelCountries = (env.KS_TRAVEL_COUNTRIES ?? '').split(',').map((x) => x.trim().toUpperCase()).filter(Boolean);
  for (const c of travelCountries) if (!/^[A-Z]{2}$/.test(c)) throw new Error('KS_TRAVEL_COUNTRIES: two-letter country codes, comma-separated');

  const allowedOnlyRaw = env.KS_ALLOWED_ONLY?.trim() || 'off';
  if (allowedOnlyRaw !== 'off' && allowedOnlyRaw !== 'report-only' && allowedOnlyRaw !== 'on') throw new Error('KS_ALLOWED_ONLY: off, report-only or on');
  if (allowedOnlyRaw !== 'off' && !allowedCountries.length) throw new Error('KS_ALLOWED_ONLY needs KS_ALLOWED_COUNTRIES');
  if (allowedOnlyRaw !== 'off' && !breakGlassUserIds.length) throw new Error('KS_ALLOWED_ONLY needs KS_BREAK_GLASS_USER_IDS');

  const controlPlaneUrl = env.KS_CONTROL_PLANE_URL?.trim() || undefined;
  const enforcerKeyUrl = env.KS_ENFORCER_KEY?.trim() || undefined;
  if (controlPlaneUrl && !enforcerKeyUrl) throw new Error('KS_ENFORCER_KEY is required with KS_CONTROL_PLANE_URL');

  return {
    config: {
      tenant,
      enforcer,
      platformKeys: pk,
      controllerKeys,
      platformMaxLevel: Number(maxRaw) as Level,
      requireTwoForTenantLockdown: twoRaw === 'true',
      allowedCountries: new Set(allowedCountries),
      requesterKeys,
      travelCountries: new Set(travelCountries),
    },
    mode: modeRaw,
    setup: setupRaw,
    level1GroupId,
    level2GroupId,
    tenantLevel1PolicyIds,
    tenantLevel2PolicyIds,
    tenantLevel3PolicyIds,
    consentAtLevel2: bool('KS_TENANT_LEVEL2_BLOCK_CONSENT', true),
    defenderIsolate: bool('KS_DEFENDER_ISOLATE', false),
    lockdownExcludeUserIds,
    breakGlassUserIds,
    allowedOnly: allowedOnlyRaw,
    stateEndpoint: env.KS_STATE_ENDPOINT?.trim() || undefined,
    controlPlaneUrl,
    enforcerKeyUrl,
    commandsFile: env.KS_COMMANDS_FILE?.trim() || undefined,
    commandsBlobUrl: env.KS_COMMANDS_BLOB_URL?.trim() || undefined,
  };
}
