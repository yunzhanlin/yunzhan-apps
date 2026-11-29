import {validateManifest as historicalValidate} from './lib.mjs';
export const taskOpenSSHFeature='task-openssh-inventory-v1';
const historicalVersions=new Set(['1.0','1.0-compat1','1.1.0','1.2.0','1.2.1']);
export function taskManagerErrors(app){
 const requested=Array.isArray(app?.required_panel_features)&&app.required_panel_features.includes(taskOpenSSHFeature);
 const newer=app?.id==='task-manager'&&!historicalVersions.has(app.version);
 if(!requested&&!newer)return null;
 const {required_panel_features,...base}=app;
 const errors=historicalValidate(base);
 const allowed=new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);
 if(Object.keys(app).some(k=>!allowed.has(k)))errors.push('unknown Task manifest field');
 if(app.id!=='task-manager'||app.version!=='1.3.2'||app.delivery?.provider!=='panel-module'||app.delivery?.target!=='task-manager'||app.delivery?.manage_route!=='app-modules'||app.health?.probe!=='panel-api'||app.health?.target!=='/api/app-modules/task-manager'||!Array.isArray(required_panel_features)||required_panel_features.length!==1||required_panel_features[0]!==taskOpenSSHFeature)errors.push('Task1.3.2 requires its exact module, route, health path and compiled OpenSSH inventory capability');
 return errors;
}
