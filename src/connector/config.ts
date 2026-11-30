/**
 * Configuration from the Function's app settings, set by the organisation's own administrator.
 * The control plane's keys are not configuration: they are built into the release
 * (src/release/platform-keys.ts, PROTOCOL.md §9.1).
 *
 * KS_TENANT, KS_ENFORCER           ids at the control plane (must match the commands)
 * KS_MODE                          report-only (default) | enforce
 * KS_PLATFORM_MAX_LEVEL            0–3, default 1
 * KS_REQUIRE_TWO_FOR_LOCKDOWN      true (default) | false
 * KS_CONTROLLER_KEYS               controller public keys, base64url SPKI, comma-separated.
 *                                  Interim until the setup page (§9.5) enrolls controllers.
 * KS_LEVEL1_GROUP_ID               Entra object id of the Kill-Switch level-1 group
 * KS_STATE_ENDPOINT                https://<account>.table.core.windows.net
 * KS_CONTROL_PLANE_URL             https://… (optional until the control plane exists)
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
  level1GroupId: string;
  stateEndpoint?: string;
  controlPlaneUrl?: string;
  commandsFile?: string;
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

  const level1GroupId = need('KS_LEVEL1_GROUP_ID');
  if (!isGuid(level1GroupId)) throw new Error('KS_LEVEL1_GROUP_ID: not an object id');

  return {
    config: {
      tenant,
      enforcer,
      platformKeys: pk,
      controllerKeys,
      platformMaxLevel: Number(maxRaw) as Level,
      requireTwoForTenantLockdown: twoRaw === 'true',
    },
    mode: modeRaw,
    level1GroupId: level1GroupId.toLowerCase(),
    stateEndpoint: env.KS_STATE_ENDPOINT?.trim() || undefined,
    controlPlaneUrl: env.KS_CONTROL_PLANE_URL?.trim() || undefined,
    commandsFile: env.KS_COMMANDS_FILE?.trim() || undefined,
  };
}
