import {validateManifest as historicalValidate} from './lib.mjs';
export const diskCurrentFeatures=['disk-inode-usage-v1','disk-host-jobs-v1','disk-host-cancel-seal-v1'];
export const diskAgeFeatures=[...diskCurrentFeatures,'disk-host-file-age-v1'];
const historicalVersions=new Set(['1.0','1.0-compat1','1.1.0','1.2.0','1.3.0','1.4.0']);
export function diskCurrentErrors(app){
 const requested=Array.isArray(app?.required_panel_features)&&[diskCurrentFeatures[2],diskAgeFeatures[3]].some(feature=>app.required_panel_features.includes(feature));
 if(!requested&&!(app?.id==='disk-analysis'&&!historicalVersions.has(app.version)))return null;
 // Preserve the old validator byte-for-byte and validate its exact historical
 // structural contract. The new identity and all capabilities are closed below.
 const errors=historicalValidate({...app,version:'1.4.0',required_panel_features:diskCurrentFeatures.slice(0,2)});
 const allowed=new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);
 if(Object.keys(app).some(k=>!allowed.has(k)))errors.push('unknown Disk manifest field');
 const expected=app.version==='1.4.1'?diskCurrentFeatures:app.version==='1.4.2'?diskAgeFeatures:null;
 if(app.id!=='disk-analysis'||!expected||app.delivery?.provider!=='panel-module'||app.delivery?.target!=='disk-analysis'||app.delivery?.manage_route!=='app-modules'||app.health?.probe!=='panel-api'||app.health?.target!=='/api/app-modules/disk-analysis'||JSON.stringify(app.required_panel_features)!==JSON.stringify(expected))errors.push('Disk release requires exact identity, health path and ordered compiled capabilities');
 return errors;
}
