import {verifiedTaskPredecessor} from '../tools/task-predecessor.mjs';
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';
import {validatePublishedManifest,redisAOFReplayFeature}from'../tools/build.mjs';
import {validateManifest as historicalValidate}from'../tools/lib.mjs';
const app=JSON.parse(fs.readFileSync(new URL('../registry/apps.json',import.meta.url))).apps.find(a=>a.id==='redis');
export function redisAOFNegativeManifests(){
 const cases=[];for(const kind of['missing','empty','duplicate','unknown','id','provider','target','route','old-feature-label','future','alias','numeric-alias','unknown-field','traversal']){
  const m=structuredClone(app);switch(kind){case'missing':delete m.required_panel_features;break;case'empty':m.required_panel_features=[];break;case'duplicate':m.required_panel_features.push(redisAOFReplayFeature);break;case'unknown':m.required_panel_features=['redis-aof-transaction-replay-v0'];break;case'id':m.id='other';break;case'provider':m.delivery.provider='panel-module';break;case'target':m.delivery.target='redis-8.2.10';break;case'route':m.delivery.manage_route='runtimes';break;case'old-feature-label':m.version='8.2.11-compat2';break;case'future':m.version='8.2.12-compat3';delete m.required_panel_features;break;case'alias':m.version+='-other';delete m.required_panel_features;break;case'numeric-alias':m.version='8.2.11-compat03';delete m.required_panel_features;break;case'unknown-field':m.verified=true;break;case'traversal':m.version='../8.2.11';break;}cases.push({kind,manifest:m});
 }return cases;
}
test('current publisher admits only the exact repaired Redis package while the historical validator still refuses its feature',()=>{
 assert.equal(app.version,'8.2.11-compat3');assert.deepEqual(validatePublishedManifest(app),[]);assert(historicalValidate(app).length>0);
 for(const {kind,manifest}of redisAOFNegativeManifests())assert(validatePublishedManifest(manifest).length>0,kind);
});
test('all other current applications use the unchanged historical validator',()=>{
 const apps=verifiedTaskPredecessor().registry.apps;
 for(const current of apps.filter(a=>a.id!=='redis')){const m=current.id==='daily-report'?JSON.parse(fs.readFileSync(new URL('../dist/apps/daily-report/1.4.0/manifest.json',import.meta.url))):current;assert.deepEqual(validatePublishedManifest(m),historicalValidate(m),m.id);}
});
