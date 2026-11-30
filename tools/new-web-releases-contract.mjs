import{nfsCurrentErrors}from'./nfs-current-contract.mjs';
import{ftpCurrentErrors}from'./ftp-current-contract.mjs';
import {validateManifest as historicalValidate} from './lib.mjs';

const schedule = 'daily-report-schedule-v1';
const workspace = 'daily-report-outbound-workspace-v1';
const replay = 'redis-aof-transaction-replay-v1';
const fileMonitorPolicyWorkspace = 'file-monitor-policy-workspace-v1';
const oldDaily = new Set(['1.0','1.0-compat1','1.1.0','1.2.0','1.3.0','1.4.0','1.4.1']);
const oldRedis = new Set(['8.2.10','8.2.10-compat1','8.2.11','8.2.11-compat1','8.2.11-compat2']);
const allowed = new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);

// Extend only reviewed new identities. Historical manifests still run through
// their original verifier, including the exact Daily1.4.1 schedule contract.
export function validateNewWebManifest(app) {
  if (!app || typeof app !== 'object' || Array.isArray(app)) return ['manifest object required'];
  const nfsErrors=nfsCurrentErrors(app);if(nfsErrors!==null)return nfsErrors;
  const ftpErrors=ftpCurrentErrors(app);if(ftpErrors!==null)return ftpErrors;
  const requested = Array.isArray(app.required_panel_features) ? app.required_panel_features : [];
  if ((app.id === 'file-monitor' && app.version === '1.4.2') || requested.includes(fileMonitorPolicyWorkspace)) {
    const {required_panel_features, ...base} = app;
    const errors = historicalValidate(base);
    if (Object.keys(app).some(key => !allowed.has(key))) errors.push('unknown file monitor manifest field');
    if (app.id !== 'file-monitor' || app.version !== '1.4.2' || app.delivery?.provider !== 'panel-module'
        || app.delivery?.target !== 'file-monitor' || app.delivery?.manage_route !== 'app-modules'
        || app.health?.probe !== 'panel-api' || app.health?.target !== '/api/app-modules/file-monitor'
        || requested.length !== 1 || requested[0] !== fileMonitorPolicyWorkspace) {
      errors.push('file monitor policy controls require the exact reviewed 1.4.2 identity and feature');
    }
    return errors;
  }
  const daily = app.id === 'daily-report' && !oldDaily.has(app.version) || requested.includes(workspace);
  const redis = app.id === 'redis' && !oldRedis.has(app.version) || requested.includes(replay)
    || app.delivery?.target === 'redis-8.2.11' && (app.id !== 'redis' || !oldRedis.has(app.version));
  if (!daily && !redis) return historicalValidate(app);
  const {required_panel_features, ...base} = app;
  const errors = historicalValidate(base);
  if (Object.keys(app).some(key => !allowed.has(key))) errors.push('unknown new web manifest field');
  const expected = daily ? [schedule, workspace] : [replay];
  const identity = daily
    ? app.id === 'daily-report' && app.version === '1.4.2' && app.delivery?.provider === 'panel-module' && app.delivery?.target === 'daily-report' && app.delivery?.manage_route === 'app-modules'
    : app.id === 'redis' && app.version === '8.2.11-compat3' && app.delivery?.provider === 'runtime' && app.delivery?.target === 'redis-8.2.11' && app.delivery?.manage_route === 'databases';
  if (!identity || daily && redis || !Array.isArray(required_panel_features) || required_panel_features.length !== expected.length || expected.some((feature,index) => required_panel_features[index] !== feature)) errors.push('new web revision requires its exact identity and ordered compiled features');
  return errors;
}
