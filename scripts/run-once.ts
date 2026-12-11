/**
 * One connector cycle from your own machine or Azure Cloud Shell, signed in with `az login`, with
 * the state in a local file. For the pilot and for testing; production runs as the Azure Function.
 *
 *   KS_TENANT=… KS_ENFORCER=… KS_LEVEL1_GROUP_ID=… KS_CONTROLLER_KEYS=… [KS_MODE=enforce] \
 *     node dist/scripts/run-once.js --state ks-state.json --commands commands.json
 *
 * Prints the cycle report. The audit trail is appended to <state>.audit.jsonl.
 */
import { parseArgs } from 'node:util';
import { AzureCliTokens, FileCommandSource, FileStateStore, GraphClient, loadSettings, runCycle } from '../src/connector/index.ts';

const { values } = parseArgs({ options: { state: { type: 'string' }, commands: { type: 'string' } } });
if (!values.state) throw new Error('--state <file> is required');
const settings = loadSettings(process.env);
const report = await runCycle({
  config: settings.config,
  mode: settings.mode,
  // Local runs only find the groups and policies; creating them is the Function's (setup.ts).
  setup: 'off',
  level1GroupId: settings.level1GroupId,
  level2GroupId: settings.level2GroupId,
  tenantLevel1PolicyIds: settings.tenantLevel1PolicyIds,
  tenantLevel2PolicyIds: settings.tenantLevel2PolicyIds,
  tenantLevel3PolicyIds: settings.tenantLevel3PolicyIds,
  consentAtLevel2: settings.consentAtLevel2,
  breakGlassUserIds: settings.breakGlassUserIds,
  allowedCountries: settings.config.allowedCountries,
  allowedOnly: settings.allowedOnly,
  store: new FileStateStore(values.state, `${values.state}.audit.jsonl`),
  source: values.commands ? new FileCommandSource(values.commands) : { fetch: async () => [] },
  m365: new GraphClient(new AzureCliTokens()),
  log: (line) => console.error(line),
});
console.log(JSON.stringify(report, null, 2));
process.exitCode = report.ok ? 0 : 1;
