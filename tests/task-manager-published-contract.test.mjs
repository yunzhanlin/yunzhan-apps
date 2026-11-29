import {verifiedDiskPredecessor} from '../tools/disk-predecessor.mjs';
import {verifiedTaskPredecessor} from '../tools/task-predecessor.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {validatePublishedManifest} from '../tools/build.mjs';
import {validateManifest as historical} from '../tools/lib.mjs';
import {taskOpenSSHFeature} from '../tools/task-manager-contract.mjs';
const app=JSON.parse(fs.readFileSync(new URL('../registry/apps.json',import.meta.url))).apps.find(a=>a.id==='task-manager');
test('Task132 publishes only the compiled full inventory contract and retains original121 publication',()=>{
 assert.equal(app.version,'1.3.2');assert.deepEqual(app.required_panel_features,[taskOpenSSHFeature]);assert.deepEqual(validatePublishedManifest(app),[]);assert(historical(app).length>0);
 const old=JSON.parse(fs.readFileSync(new URL('../dist/apps/task-manager/1.2.1/manifest.json',import.meta.url)));assert.deepEqual(validatePublishedManifest(old),historical(old));assert.deepEqual(historical(old),[]);
});
test('Task inventory cannot be borrowed by old, future, aliased or foreign modules',()=>{
 for(const kind of ['missing','empty','duplicate','unknown-feature','old-host-feature','old-sysv-feature','foreign-id','foreign-target','foreign-provider','foreign-route','missing-route','foreign-health','foreign-probe','future','future-no-feature','version-alias','old-label','extra-field']){
  const a=structuredClone(app);
  switch(kind){case'missing':delete a.required_panel_features;break;case'empty':a.required_panel_features=[];break;case'duplicate':a.required_panel_features.push(taskOpenSSHFeature);break;case'unknown-feature':a.required_panel_features.push('task-unknown-v1');break;case'old-host-feature':a.required_panel_features=['task-host-inventory-v1'];break;case'old-sysv-feature':a.required_panel_features=['task-sysv-startup-v1'];break;case'foreign-id':a.id='other';break;case'foreign-target':a.delivery.target='other';break;case'foreign-provider':a.delivery.provider='runtime';break;case'foreign-route':a.delivery.manage_route='settings';break;case'missing-route':delete a.delivery.manage_route;break;case'foreign-health':a.health.target='/api/other';break;case'foreign-probe':a.health.probe='binary';break;case'future':a.version='1.3.3';break;case'future-no-feature':a.version='1.3.3';delete a.required_panel_features;break;case'version-alias':a.version='1.3.2-compat1';break;case'old-label':a.version='1.2.1';break;case'extra-field':a.accepted=true;break;}
  assert(validatePublishedManifest(a).length>0,kind);
 }
});
test('Task current schema has a closed exact capability binding',()=>{
 const schema=JSON.parse(fs.readFileSync(new URL('../schema/current-app.schema.json',import.meta.url)));assert(schema.properties.required_panel_features.items.enum.includes(taskOpenSSHFeature));const rule=schema.allOf.find(r=>r.then?.properties?.id?.const==='task-manager');assert(rule);assert.equal(rule.then.properties.version.const,'1.3.2');assert.deepEqual(rule.then.properties.required_panel_features.const,[taskOpenSSHFeature]);assert.equal(rule.then.properties.health.properties.target.const,'/api/app-modules/task-manager');
});

test('only Task changes from the authentic signed published predecessor; all other39 original manifests remain exact',()=>{const old=verifiedTaskPredecessor().registry.apps;const now=verifiedDiskPredecessor().registry.apps;assert.equal(now.length,40);assert.deepEqual(now.filter(a=>a.id!=='task-manager'),old.filter(a=>a.id!=='task-manager'));assert.equal(old.find(a=>a.id==='task-manager').version,'1.2.1');assert.equal(now.find(a=>a.id==='task-manager').version,'1.3.2');});
