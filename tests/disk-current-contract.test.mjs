import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';
import {validatePublishedManifest} from '../tools/build.mjs';
import {validateManifest as historical} from '../tools/lib.mjs';
import {diskCurrentFeatures,diskAgeFeatures} from '../tools/disk-current-contract.mjs';
import {verifiedDiskPredecessor} from '../tools/disk-predecessor.mjs';
import {registryBeforeFTP9} from '../tools/ftp-predecessor.mjs';
const current=registryBeforeFTP9(JSON.parse(fs.readFileSync(new URL('../registry/reviewed-catalogs/before-NFS134-stable-20261130/registry/apps.json',import.meta.url)))),app=current.apps.find(a=>a.id==='disk-analysis');
test('Disk141 keeps the exact existing cancellation capability and original140 manifest unchanged',()=>{
 assert.equal(app.version,'1.4.1');assert.deepEqual(app.required_panel_features,diskCurrentFeatures);assert.deepEqual(validatePublishedManifest(app),[]);assert(historical(app).length>0);
 const old=verifiedDiskPredecessor().registry.apps.find(a=>a.id==='disk-analysis');assert.equal(old.version,'1.4.0');assert.deepEqual(validatePublishedManifest(old),historical(old));assert.deepEqual(historical(old),[]);
});
test('Disk141 rejects missing reordered borrowed future aliased and incomplete handler identities',()=>{
 const mutations=[a=>delete a.required_panel_features,a=>a.required_panel_features=[],a=>a.required_panel_features=diskCurrentFeatures.slice(0,2),a=>a.required_panel_features=[...diskCurrentFeatures].reverse(),a=>a.required_panel_features.push(diskCurrentFeatures[2]),a=>a.required_panel_features=['disk-host-cancel-seal-v1'],a=>a.required_panel_features.push('unknown-v1'),a=>a.id='other',a=>a.delivery.target='other',a=>a.delivery.provider='runtime',a=>a.delivery.manage_route='settings',a=>delete a.delivery.manage_route,a=>a.health.target='/api/other',a=>a.health.probe='binary',a=>a.version='1.4.2',a=>{a.version='1.4.2';delete a.required_panel_features},a=>a.version='1.4.1-compat1',a=>a.version='1.4.0',a=>a.extra=true];
 for(const change of mutations){const a=structuredClone(app);change(a);assert(validatePublishedManifest(a).length>0,change.toString());}
 for(const old of current.apps.filter(a=>a.id!=='disk-analysis')){const a=structuredClone(old);a.required_panel_features=[diskCurrentFeatures[2]];assert(validatePublishedManifest(a).length>0,old.id);}
});
test('Disk141 changes one application and preserves other39 exact predecessor manifests',()=>{
 const before=verifiedDiskPredecessor().registry.apps;assert.equal(current.apps.length,40);assert.deepEqual(current.apps.filter(a=>a.id!=='disk-analysis'),before.filter(a=>a.id!=='disk-analysis'));
 const schema=JSON.parse(fs.readFileSync(new URL('../schema/current-app.schema.json',import.meta.url)));const rule=schema.allOf.find(r=>r.then?.properties?.id?.const==='disk-analysis'&&r.then.properties.version?.const==='1.4.1');assert(rule);assert.deepEqual(rule.then.properties.required_panel_features.const,diskCurrentFeatures);assert.equal(rule.then.properties.health.properties.target.const,'/api/app-modules/disk-analysis');
});

test('new current141 catalogue still rejects every tampered legacy-boundary input',async()=>{const{catalogBeforeDisk140}=await import('./previous-disk-host-catalog.mjs');const{catalogBeforeDisk130}=await import('./previous-disk-catalog.mjs');const current=JSON.parse(fs.readFileSync(new URL('../dist/catalog-v1.json',import.meta.url)));await catalogBeforeDisk140(current);await catalogBeforeDisk130(current);for(const change of[x=>x.apps.find(a=>a.id==='redis').summary+=' tampered',x=>x.apps.find(a=>a.id==='disk-analysis').sha256='0'.repeat(64),x=>x.apps.find(a=>a.id==='disk-analysis').version='1.4.3',x=>x.generated_at='2026-10-01T00:00:00Z',x=>x.apps.pop()]){const bad=structuredClone(current);change(bad);await assert.rejects(()=>catalogBeforeDisk140(bad));await assert.rejects(()=>catalogBeforeDisk130(bad));}});

test('published Disk142 requires the mtime partition and inherited task and cancel handlers',()=>{
 const current=JSON.parse(fs.readFileSync(new URL('../registry/apps.json',import.meta.url))).apps.find(a=>a.id==='disk-analysis');
 assert.equal(current.version,'1.4.2');
 assert.deepEqual(current.required_panel_features,diskAgeFeatures);
 assert.deepEqual(validatePublishedManifest(current),[]);
 for(const changed of [
  {...current,version:'1.4.2-compat1'},
  {...current,required_panel_features:diskCurrentFeatures},
  {...current,required_panel_features:diskAgeFeatures.slice(1)},
  {...app,required_panel_features:diskAgeFeatures}
 ])assert(validatePublishedManifest(changed).length>0);
});
