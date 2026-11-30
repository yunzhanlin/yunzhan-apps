import test from'node:test';
import assert from'node:assert/strict';
import fs from'node:fs';
import{nfsCurrentErrors,nfsCurrentFeatures}from'../tools/nfs-current-contract.mjs';
import{validateManifest as historicalValidate}from'../tools/lib.mjs';

const fixture=name=>JSON.parse(fs.readFileSync(new URL('./fixtures/'+name,import.meta.url)));
const manifest=fixture('nfs133-manifest.json');
const candidate=fs.existsSync(new URL('../tools/new-web-releases-contract.mjs',import.meta.url));
const published=candidate?(await import('../tools/new-web-releases-contract.mjs')).validateNewWebManifest:(await import('../tools/build.mjs')).validatePublishedManifest;
assert.equal(typeof published,'function');

test('actual NFS133 manifest enters the publication validator with all three exact compiled capabilities',()=>{
  assert.deepEqual(nfsCurrentErrors(manifest),[]);assert.deepEqual(published(manifest),[]);
  assert.deepEqual(manifest.required_panel_features,nfsCurrentFeatures);
});
test('NFS133 rejects aliases missing handlers foreign routes and changes to compatibility or preservation',()=>{
  for(const mutate of[
    m=>m.version='1.3.2',m=>m.version='1.3.4',m=>m.version='1.3.3-compat1',m=>m.id='other',
    m=>delete m.required_panel_features,m=>m.required_panel_features.pop(),m=>m.required_panel_features.reverse(),
    m=>m.required_panel_features=m.required_panel_features.filter(x=>x!=='nfs-fixed-service-entry-v1'),
    m=>m.required_panel_features=m.required_panel_features.filter(x=>x!=='nfs-site-archive-preflight-v1'),
    m=>m.required_panel_features.push('unknown'),m=>m.required_panel_features.push(nfsCurrentFeatures[0]),
    m=>m.delivery.provider='runtime',m=>m.delivery.target='other',m=>m.delivery.manage_route='files',
    m=>m.health.target='/api/other',m=>m.health.probe='binary',m=>m.stage='preview',m=>m.risk='maintained',
    m=>m.compatibility.os.push('other'),m=>m.compatibility.architectures=['arm64'],
    m=>m.uninstall.preserve_data=false,m=>m.uninstall.reference_check=false,m=>m.extra=true,
    m=>m.capabilities=Array(13).fill('extra'),m=>m.delivery.command='unexpected',
  ]){
    const value=structuredClone(manifest);mutate(value);assert(published(value).length>0,JSON.stringify(value));
  }
});
test('historical NFS manifests still execute their unchanged historical validator',()=>{
  for(const name of['nfs130-manifest.json','nfs132-manifest.json']){
    const old=fixture(name);assert.equal(nfsCurrentErrors(old),null);assert.deepEqual(published(old),historicalValidate(old));
  }
  assert.equal(nfsCurrentErrors({id:'redis',version:'8.2.11'}),null);
});
