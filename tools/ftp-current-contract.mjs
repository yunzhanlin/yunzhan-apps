import {canonical, validateManifest as historicalValidate} from './lib.mjs';
export const ftpCurrentFeatures=['pure-ftpd-transfer-history-v1','pure-ftpd-confined-build-v1'];
export const ftpHistoricalVersions=['1.0.50','1.0.50-compat1','1.0.50-compat2','1.0.50-compat3','1.0.50-compat4','1.0.52','1.0.54-compat5','1.0.54-compat6'];
const accountWorkspace = 'pure-ftpd-account-workspace-v1';
const workspaceVersion = '1.0.54-compat10';
const workspaceFeatures = [...ftpCurrentFeatures, accountWorkspace];
const transferWorkspace = 'pure-ftpd-server-transfer-capability-v1';
const transferVersion = '1.0.54-compat11';

function ftpAccountWorkspaceErrors(app) {
  const {required_panel_features, ...base} = app;
  const errors = historicalValidate({...base, version: '1.0.54-compat9'});
  const expected = {
    id: 'pure-ftpd', version: app.version === transferVersion ? transferVersion : workspaceVersion, name: 'Pure-FTPd',
    stage: 'ready', category: 'deployment', risk: 'privileged',
    delivery: {provider: 'panel-module', target: 'pure-ftpd', manage_route: 'app-modules'},
    health: {probe: 'panel-api', target: '/api/app-modules/pure-ftpd'},
    uninstall: {preserve_data: true, reference_check: true},
    compatibility: {os: ['debian-12', 'debian-13', 'ubuntu-22.04', 'ubuntu-24.04', 'ubuntu-26.04'],
      architectures: ['amd64', 'arm64']},
    required_panel_features: app.version === transferVersion ? [...workspaceFeatures, transferWorkspace] : workspaceFeatures,
  };
  const allowed = new Set([...Object.keys(expected), 'schema_version', 'summary', 'capabilities']);
  if (Object.keys(app).some((key) => !allowed.has(key))) errors.push('Unknown FTP application manifest field');
  for (const [key, value] of Object.entries(expected)) {
    if (canonical(app[key]) !== canonical(value)) errors.push('FTP account workspace requires the exact ' + key);
  }
  return errors;
}

export function ftpCurrentErrors(app){
 if ((app?.id === 'pure-ftpd' && [workspaceVersion, transferVersion].includes(app.version)) ||
     (Array.isArray(app?.required_panel_features) && app.required_panel_features.some(feature => feature === accountWorkspace || feature === transferWorkspace))) {
   return ftpAccountWorkspaceErrors(app);
 }
 // Original candidate7/8 retain the exact historical validator.
 if(app?.id==='pure-ftpd'&&['1.0.54-compat7','1.0.54-compat8'].includes(app.version)&&!app.required_panel_features?.includes('pure-ftpd-confined-build-v1'))return null;
 const requested=Array.isArray(app?.required_panel_features)&&app.required_panel_features.some(feature=>ftpCurrentFeatures.includes(feature));
 const scope=app?.id==='pure-ftpd'||app?.delivery?.target==='pure-ftpd';
 if(!requested&&!(scope&&!ftpHistoricalVersions.includes(app.version)))return null;
 const {required_panel_features,...base}=app;
 const errors=historicalValidate(base);
 const allowed=new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);
 if(Object.keys(app).some(key=>!allowed.has(key)))errors.push('unknown FTP manifest field');
 if(app.id!=='pure-ftpd'||app.version!=='1.0.54-compat9'||app.delivery?.provider!=='panel-module'||app.delivery?.target!=='pure-ftpd'||app.delivery?.manage_route!=='app-modules'||app.health?.probe!=='panel-api'||app.health?.target!=='/api/app-modules/pure-ftpd'||JSON.stringify(required_panel_features)!==JSON.stringify(ftpCurrentFeatures))errors.push('FTP compat9 requires its exact identity, module, route, health path and ordered transfer-history and confined-build features');
 return errors;
}
