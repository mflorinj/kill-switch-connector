/**
 * The Kill-Switch groups and Conditional Access policies, as setup creates them (setup.ts). They are
 * here, in the open, so an organisation can read exactly what will be created in its tenant, and
 * change the policies afterwards in the Entra admin centre if it wants something stricter or milder.
 *
 * Every policy excludes the organisation's break-glass accounts. The policies that target a group
 * are on from the start: the group is empty until Kill-Switch puts someone in it. The
 * organisation-wide policies are created off; Kill-Switch switches them on at their level.
 */
export const GROUP_NAMES = { 1: 'Kill-Switch Level 1', 2: 'Kill-Switch Level 2' } as const;

export const GROUP_DESCRIPTIONS = {
  1: 'Kill-Switch: users at level 1 (Skærpet). Managed by the Kill-Switch connector; do not add members by hand.',
  2: 'Kill-Switch: users at level 2 (Karantæne). Managed by the Kill-Switch connector; do not add members by hand.',
} as const;

export const POLICY_NAMES = {
  user1: 'Kill-Switch Level 1 (users)',
  user2: 'Kill-Switch Level 2 (users)',
  tenant1: 'Kill-Switch Level 1 (organisation)',
  tenant2: 'Kill-Switch Level 2 (organisation)',
  tenant3: 'Kill-Switch Level 3 (organisation)',
} as const;

/** The countries blocked by Kill-Switch (PROTOCOL.md §1.1): one named location and one policy. */
export const COUNTRY_LOCATION_NAME = 'Kill-Switch blocked countries';
export const COUNTRY_POLICY_NAME = 'Kill-Switch blocked countries';

export function countryLocationTemplate(countries: readonly string[]): Record<string, unknown> {
  return {
    '@odata.type': '#microsoft.graph.countryNamedLocation',
    displayName: COUNTRY_LOCATION_NAME,
    countriesAndRegions: [...countries].sort(),
    includeUnknownCountriesAndRegions: false,
    countryLookupMethod: 'clientIpAddress',
  };
}

/** No sign-in from the blocked countries, for everyone except the break-glass accounts. Created off. */
export function countryPolicyTemplate(locationId: string, breakGlass: readonly string[]): Record<string, unknown> {
  return {
    displayName: COUNTRY_POLICY_NAME,
    state: 'disabled',
    conditions: {
      clientAppTypes: ['all'],
      applications: allApps,
      users: { includeUsers: ['All'], excludeUsers: [...new Set(breakGlass)] },
      locations: { includeLocations: [locationId] },
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  };
}

/**
 * Sign-in only from the countries the organisation works from (PROTOCOL.md §1.2): one named location
 * with those countries, and one policy that blocks sign-in from everywhere else, for everyone except
 * the break-glass accounts and the people travelling (the group below, managed by the connector).
 */
export const ALLOWED_LOCATION_NAME = 'Kill-Switch allowed countries';
export const ALLOWED_POLICY_NAME = 'Kill-Switch allowed countries only';
export const TRAVELLERS_GROUP_NAME = 'Kill-Switch travellers';
export const TRAVELLERS_GROUP_DESCRIPTION =
  'Kill-Switch: people with a travel exception in force. Excluded from "Kill-Switch allowed countries only" while they are in a travel group. Managed by the Kill-Switch connector; do not add members by hand.';

/** A travel exception for one set of countries: "Kill-Switch travel ES" or "Kill-Switch travel ES-FR". */
export function travelName(countries: readonly string[]): string {
  return `Kill-Switch travel ${[...countries].sort().join('-')}`;
}
export function travelGroupDescription(countries: readonly string[]): string {
  return `Kill-Switch: people travelling to ${[...countries].sort().join(', ')}. Managed by the Kill-Switch connector; do not add members by hand.`;
}

export function namedCountriesTemplate(displayName: string, countries: readonly string[]): Record<string, unknown> {
  return {
    '@odata.type': '#microsoft.graph.countryNamedLocation',
    displayName,
    countriesAndRegions: [...new Set(countries)].sort(),
    includeUnknownCountriesAndRegions: false,
    countryLookupMethod: 'clientIpAddress',
  };
}

/**
 * Block sign-in from everywhere outside `locationId`. Created off.
 * - The base policy: everyone except break-glass and the travellers group.
 * - A travel policy: only the travel group (the location then holds the allowed countries and the
 *   travel countries).
 */
export function outsideLocationPolicyTemplate(
  displayName: string,
  locationId: string,
  { includeGroup, excludeGroup, breakGlass }: { includeGroup?: string; excludeGroup?: string; breakGlass: readonly string[] },
): Record<string, unknown> {
  return {
    displayName,
    state: 'disabled',
    conditions: {
      clientAppTypes: ['all'],
      applications: allApps,
      users: {
        ...(includeGroup ? { includeGroups: [includeGroup] } : { includeUsers: ['All'] }),
        excludeUsers: [...new Set(breakGlass)],
        ...(excludeGroup ? { excludeGroups: [excludeGroup] } : {}),
      },
      locations: { includeLocations: ['All'], excludeLocations: [locationId] },
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  };
}

export type PolicyKey = keyof typeof POLICY_NAMES;

type State = 'enabled' | 'disabled' | 'enabledForReportingButNotEnforced';

const allApps = { includeApplications: ['All'] };

/** Microsoft's built-in authentication strength "Phishing-resistant MFA". */
export const PHISHING_RESISTANT_MFA = '00000000-0000-0000-0000-000000000004';

/**
 * @param groups      the Kill-Switch groups' object ids
 * @param breakGlass  break-glass accounts: excluded from every policy
 * @param lockdownExclude  further accounts excluded from lockdown only (for example the people who
 *                         must keep working during a lockdown)
 */
export function policyTemplate(
  key: PolicyKey,
  { groups, breakGlass, lockdownExclude = [], state }: { groups: { 1?: string; 2?: string }; breakGlass: string[]; lockdownExclude?: string[]; state: State },
): Record<string, unknown> {
  const users = (include: Record<string, string[]>, extraExclude: string[] = []) => ({
    ...include,
    excludeUsers: [...new Set([...breakGlass, ...extraExclude])],
  });
  const base = { displayName: POLICY_NAMES[key], state };
  switch (key) {
    case 'user1':
      // Level 1 for a user: a new sign-in with MFA every time.
      return {
        ...base,
        conditions: { clientAppTypes: ['all'], applications: allApps, users: users({ includeGroups: [need(groups[1])] }) },
        grantControls: { operator: 'OR', builtInControls: ['mfa'] },
        sessionControls: { signInFrequency: { isEnabled: true, frequencyInterval: 'everyTime', authenticationType: 'primaryAndSecondaryAuthentication' } },
      };
    case 'user2':
      // Level 2 for a user: no sign-in at all.
      return {
        ...base,
        conditions: { clientAppTypes: ['all'], applications: allApps, users: users({ includeGroups: [need(groups[2])] }) },
        grantControls: { operator: 'OR', builtInControls: ['block'] },
      };
    case 'tenant1':
      // Level 1 for everyone: MFA and a new sign-in every hour.
      return {
        ...base,
        conditions: { clientAppTypes: ['all'], applications: allApps, users: users({ includeUsers: ['All'] }) },
        grantControls: { operator: 'OR', builtInControls: ['mfa'] },
        sessionControls: {
          signInFrequency: { isEnabled: true, value: 1, type: 'hours', frequencyInterval: 'timeBased', authenticationType: 'primaryAndSecondaryAuthentication' },
          persistentBrowser: { isEnabled: true, mode: 'never' },
        },
      };
    case 'tenant2':
      // Level 2 for everyone: only phishing-resistant MFA (passkey or FIDO2 key) and a new sign-in
      // every hour. No device management needed: stolen passwords, phished codes and stolen
      // sessions stop working, people with a passkey keep working from their own devices.
      return {
        ...base,
        conditions: { clientAppTypes: ['all'], applications: allApps, users: users({ includeUsers: ['All'] }) },
        grantControls: { operator: 'OR', authenticationStrength: { id: PHISHING_RESISTANT_MFA } },
        sessionControls: {
          signInFrequency: { isEnabled: true, value: 1, type: 'hours', frequencyInterval: 'timeBased', authenticationType: 'primaryAndSecondaryAuthentication' },
          persistentBrowser: { isEnabled: true, mode: 'never' },
        },
      };
    case 'tenant3':
      // Level 3 (lockdown): no sign-in, except the break-glass accounts and the listed accounts.
      return {
        ...base,
        conditions: { clientAppTypes: ['all'], applications: allApps, users: users({ includeUsers: ['All'] }, lockdownExclude) },
        grantControls: { operator: 'OR', builtInControls: ['block'] },
      };
  }
}

function need(id: string | undefined): string {
  if (!id) throw new Error('template: group missing');
  return id;
}
