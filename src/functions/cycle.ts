/**
 * The Azure Function: one connector cycle every 30 seconds, as the managed identity.
 * Timer triggers run on one instance at a time, so cycles never overlap.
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
  runCycle,
  TableStateStore,
  type CommandSource,
} from '../connector/index.ts';

const settings = loadSettings(process.env);
const tokens = new ManagedIdentityTokens(process.env, process.env.AZURE_CLIENT_ID?.trim() || undefined);
if (!settings.stateEndpoint) throw new Error('missing setting KS_STATE_ENDPOINT');
const store = new TableStateStore(settings.stateEndpoint, settings.config.enforcer, tokens);
// The enforcer key is opened on first use, and again after a failure.
let enforcerKey: Promise<EnforcerKey> | null = null;
const openKey = (): Promise<EnforcerKey> => {
  enforcerKey ??= KeyVaultEnforcerKey.open(settings.enforcerKeyUrl as string, tokens).catch((e: unknown) => {
    enforcerKey = null;
    throw e;
  });
  return enforcerKey;
};
const source: CommandSource = settings.controlPlaneUrl
  ? new ControlPlaneSource(settings.controlPlaneUrl, settings.config.enforcer, openKey)
  : settings.commandsBlobUrl
    ? new BlobCommandSource(settings.commandsBlobUrl, tokens)
    : settings.commandsFile
      ? new FileCommandSource(settings.commandsFile)
      : { fetch: async () => [] };
const m365 = new GraphClient(tokens);
const defender = settings.defenderIsolate ? new DefenderClient(tokens) : null;
// One per instance: report-only audits a repeated "would do" once, not every 30 seconds.
const reportOnlyMemo: { last?: string; at?: number } = {};
const rejectionMemo = new Map<string, number>();

app.timer('cycle', {
  schedule: '*/30 * * * * *',
  runOnStartup: false,
  handler: async (_t: Timer, ctx: InvocationContext) => {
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
      defender,
      lockdownExcludeUserIds: settings.lockdownExcludeUserIds,
      breakGlassUserIds: settings.breakGlassUserIds,
      store,
      source,
      m365,
      reportOnlyMemo,
      rejectionMemo,
      log: (line) => ctx.log(line),
    });
    if (!report.ok) ctx.warn(JSON.stringify({ stopped: report.stopped, errors: report.errors }));
  },
});
