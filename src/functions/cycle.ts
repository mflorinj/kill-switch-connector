/**
 * The Azure Function: one connector cycle every 30 seconds, as the managed identity.
 * Timer triggers run on one instance at a time, so cycles never overlap.
 *
 * Without KS_TENANT/KS_ENFORCER the connector first pairs itself with KS_PAIRING_CODE
 * (self-pair.ts); until it is paired, a cycle does nothing but try.
 */
import { app, type InvocationContext, type Timer } from '@azure/functions';
import {
  BlobCommandSource,
  ControlPlaneSource,
  DefenderClient,
  FileCommandSource,
  GraphClient,
  KeyVaultEnforcerKey,
  type EnforcerKey,
  loadSettings,
  ManagedIdentityTokens,
  resolveIds,
  runCycle,
  TablePairingStore,
  TableStateStore,
  type CommandSource,
  type ConnectorSettings,
  type StateStore,
} from '../connector/index.ts';
import { fingerprintOf } from '../protocol/index.ts';

const tokens = new ManagedIdentityTokens(process.env, process.env.AZURE_CLIENT_ID?.trim() || undefined);
const stateEndpoint = process.env.KS_STATE_ENDPOINT?.trim();
if (!stateEndpoint) throw new Error('missing setting KS_STATE_ENDPOINT');
const keyUrl = process.env.KS_ENFORCER_KEY?.trim();
// The enforcer key is opened on first use, and again after a failure.
let enforcerKey: Promise<EnforcerKey> | null = null;
const openKey = (): Promise<EnforcerKey> => {
  if (!keyUrl) return Promise.reject(new Error('missing setting KS_ENFORCER_KEY'));
  enforcerKey ??= KeyVaultEnforcerKey.open(keyUrl, tokens).catch((e: unknown) => {
    enforcerKey = null;
    throw e;
  });
  return enforcerKey;
};
const pairing = new TablePairingStore(stateEndpoint, tokens);

interface Ready { settings: ConnectorSettings; store: StateStore; source: CommandSource; m365: GraphClient; defender: DefenderClient | null }
let ready: Ready | null = null;
let lastPairingLog = '';
let lastSettingsError = '';
let lastWaitingLog = 0;

/** Settings and clients once the connector knows its ids (from the settings or its own pairing). */
async function prepare(log: (line: string) => void): Promise<Ready | null> {
  if (ready) return ready;
  const ids = await resolveIds({
    env: process.env,
    store: pairing,
    openKey,
    // The same failure every 30 seconds is logged once.
    log: (line) => {
      if (line !== lastPairingLog) log(line);
      lastPairingLog = line;
    },
  });
  if (!ids) return null;
  let settings: ConnectorSettings;
  try {
    settings = loadSettings({ ...process.env, KS_TENANT: ids.tenant, KS_ENFORCER: ids.enforcer });
  } catch (e) {
    // A setting is missing or wrong: say which, once, and do nothing until it is fixed.
    const msg = `not running: ${e instanceof Error ? e.message : String(e)}. Fix the app setting; the connector does nothing until then.`;
    if (msg !== lastSettingsError) log(msg);
    lastSettingsError = msg;
    return null;
  }
  const cps = settings.controlPlaneUrl ? new ControlPlaneSource(settings.controlPlaneUrl, settings.config.enforcer, openKey) : null;
  if (cps) cps.allowedCountries = [...(settings.config.allowedCountries ?? [])];
  if (cps) cps.reportOnly = settings.config.mode === 'report-only';
  const source: CommandSource = cps
    ? cps
    : settings.commandsBlobUrl
      ? new BlobCommandSource(settings.commandsBlobUrl, tokens)
      : settings.commandsFile
        ? new FileCommandSource(settings.commandsFile)
        : { fetch: async () => [] };
  ready = {
    settings,
    store: new TableStateStore(stateEndpoint as string, settings.config.enforcer, tokens),
    source,
    m365: new GraphClient(tokens),
    defender: settings.defenderIsolate ? new DefenderClient(tokens) : null,
  };
  return ready;
}

// One per instance: report-only audits a repeated "would do" once, not every 30 seconds.
const reportOnlyMemo: { last?: string; at?: number } = {};
const rejectionMemo = new Map<string, number>();
const policyWarningMemo: { last?: string; at?: number } = {};

app.timer('cycle', {
  schedule: '*/30 * * * * *',
  runOnStartup: false,
  handler: async (_t: Timer, ctx: InvocationContext) => {
    const r = await prepare((line) => ctx.log(line));
    if (!r) return;
    const { settings } = r;
    const report = await runCycle({
      config: settings.config,
      mode: settings.mode,
      setup: settings.setup,
      level1GroupId: settings.level1GroupId,
      level2GroupId: settings.level2GroupId,
      tenantLevel1PolicyIds: settings.tenantLevel1PolicyIds,
      tenantLevel2PolicyIds: settings.tenantLevel2PolicyIds,
      tenantLevel3PolicyIds: settings.tenantLevel3PolicyIds,
      consentAtLevel2: settings.consentAtLevel2,
      defender: r.defender,
      lockdownExcludeUserIds: settings.lockdownExcludeUserIds,
      breakGlassUserIds: settings.breakGlassUserIds,
      allowedCountries: settings.config.allowedCountries,
      allowedOnly: settings.allowedOnly,
      store: r.store,
      source: r.source,
      m365: r.m365,
      reportOnlyMemo,
      rejectionMemo,
      policyWarningMemo,
      log: (line) => ctx.log(line),
      warn: (line) => ctx.warn(line),
    });
    if (!report.ok) ctx.warn(JSON.stringify({ stopped: report.stopped, errors: report.errors }));
    // Until the fingerprint is confirmed at the control plane, say so every 10 minutes, with it.
    if (r.source instanceof ControlPlaneSource && r.source.awaitingConfirmation && Date.now() - lastWaitingLog > 10 * 60_000) {
      lastWaitingLog = Date.now();
      const fp = await openKey().then((k) => fingerprintOf(k.publicKey)).catch(() => '?');
      ctx.log(`waiting for confirmation: confirm fingerprint ${fp} for ${settings.config.enforcer} at the control plane`);
    }
  },
});
