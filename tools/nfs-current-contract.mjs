import {canonical, validateManifest as historicalValidate} from './lib.mjs';

export const nfsCurrentFeatures=['nfs-site-archive-preflight-v1','nfs-fixed-service-entry-v1','nfs-native-client-config-v1'];
const nfsStoreUpdateFeatures=[...nfsCurrentFeatures,'nfs-native-store-update-v1'];
const nfsKernelMountModeFeatures=[...nfsStoreUpdateFeatures,'nfs-kernel-mount-mode-v1'];
const historicalVersions=new Set(['1.0','1.0-compat1','1.1.0','1.2.0','1.3.0','1.3.1','1.3.2']);
const allowed=new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);
const required={
  id:'nfs-manager',version:'1.3.3',stage:'ready',category:'professional',risk:'privileged',
  delivery:{provider:'panel-module',target:'nfs-manager',manage_route:'app-modules'},
  compatibility:{os:['debian-12','debian-13','ubuntu-22.04','ubuntu-24.04','ubuntu-26.04'],architectures:['amd64','arm64']},
  health:{probe:'panel-api',target:'/api/app-modules/nfs-manager'},
  uninstall:{preserve_data:true,reference_check:true},required_panel_features:nfsCurrentFeatures,
};

export function nfsCurrentErrors(app){
  const requested=Array.isArray(app?.required_panel_features)&&app.required_panel_features.some(feature=>feature===nfsCurrentFeatures[1]||feature===nfsStoreUpdateFeatures.at(-1)||feature===nfsKernelMountModeFeatures.at(-1));
  if(!requested&&app?.id!=='nfs-manager'&&app?.delivery?.target!=='nfs-manager')return null;
  if(!requested&&app?.id==='nfs-manager'&&historicalVersions.has(app.version))return null;
  const {required_panel_features,...base}=app;
  // Reuse only the primitive historical checks here. The immutable 1.3.2
  // feature validator keeps its original scope; the literal fields below
  // independently bind the new version, native routes and all three handlers.
  const errors=historicalValidate({...base,version:'1.3.1'});
  if(Object.keys(app).some(key=>!allowed.has(key)))errors.push('unknown NFS manifest field');
  let contract=required;
  if(app.version==='1.3.4')contract={...required,version:app.version,required_panel_features:nfsStoreUpdateFeatures};
  if(app.version==='1.3.5')contract={...required,version:app.version,required_panel_features:nfsKernelMountModeFeatures};
  for(const[key,value]of Object.entries(contract)){
    if(canonical(app[key])!==canonical(value))errors.push('NFS requires the exact release '+key);
  }
  return errors;
}
