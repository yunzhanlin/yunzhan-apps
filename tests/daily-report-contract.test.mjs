import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {validatePublishedManifest}from '../tools/build.mjs';
import {validateManifest as historical}from '../tools/lib.mjs';
import {dailyScheduleFeature,dailyWorkspaceFeature,dailyArchiveDateFeature,dailyHeadingFeature}from '../tools/daily-report-contract.mjs';
const app=JSON.parse(fs.readFileSync(new URL('../dist/apps/daily-report/1.4.2/manifest.json',import.meta.url)));
test('published Daily142 requires exactly the real schedule and outbound workspace handlers',()=>{
 assert.equal(app.version,'1.4.2');assert.deepEqual(app.required_panel_features,[dailyScheduleFeature,dailyWorkspaceFeature]);assert.deepEqual(validatePublishedManifest(app),[]);assert(historical(app).length>0);
 const old=JSON.parse(fs.readFileSync(new URL('../dist/apps/daily-report/1.4.0/manifest.json',import.meta.url)));assert.deepEqual(validatePublishedManifest(old),historical(old));assert.deepEqual(historical(old),[]);
 const schedule=structuredClone(app);schedule.version='1.4.1';schedule.required_panel_features=[dailyScheduleFeature];assert.deepEqual(validatePublishedManifest(schedule),[]);
});
test('an incomplete, aliased, or borrowed Daily capability cannot be published',()=>{
 for(const kind of['missing','empty','schedule-only','workspace-only','duplicate','reordered','unknown-feature','foreign-id','foreign-target','foreign-provider','foreign-route','future','version-alias','old-label','extra-field']){
  const m=structuredClone(app);
  switch(kind){case'missing':delete m.required_panel_features;break;case'empty':m.required_panel_features=[];break;case'schedule-only':m.required_panel_features=[dailyScheduleFeature];break;case'workspace-only':m.required_panel_features=[dailyWorkspaceFeature];break;case'duplicate':m.required_panel_features=[dailyScheduleFeature,dailyScheduleFeature];break;case'reordered':m.required_panel_features.reverse();break;case'unknown-feature':m.required_panel_features.push('daily-unknown-v1');break;case'foreign-id':m.id='other';break;case'foreign-target':m.delivery.target='other';break;case'foreign-provider':m.delivery.provider='runtime';break;case'foreign-route':m.delivery.manage_route='settings';break;case'future':m.version='1.4.4';delete m.required_panel_features;break;case'version-alias':m.version='1.4.2-compat1';break;case'old-label':m.version='1.4.0';break;case'extra-field':m.accepted=true;break;}
  assert(validatePublishedManifest(m).length>0,kind);
 }
});
test('current schema retains historical features and exact ordered Daily revision bindings',()=>{
 const schema=JSON.parse(fs.readFileSync(new URL('../schema/current-app.schema.json',import.meta.url)));const features=schema.properties.required_panel_features.items.enum;for(const f of[dailyScheduleFeature,dailyWorkspaceFeature,'redis-aof-transaction-replay-v1'])assert(features.includes(f));
 const condition=schema.allOf.find(c=>c.then?.properties?.id?.const==='daily-report');assert(condition);assert.equal(condition.then.properties.delivery.properties.target.const,'daily-report');assert.deepEqual(condition.then.oneOf[1].properties.required_panel_features.const,[dailyScheduleFeature,dailyWorkspaceFeature]);
});

test('Daily143 binds date filtering and both existing capabilities',()=>{
 const next=JSON.parse(fs.readFileSync(new URL('../dist/apps/daily-report/1.4.3/manifest.json',import.meta.url)));
 assert.equal(next.version,'1.4.3');
 assert.deepEqual(next.required_panel_features,[...app.required_panel_features,dailyArchiveDateFeature]);
 assert.deepEqual(validatePublishedManifest(next),[]);
 for(const altered of [
  {...next,version:'1.4.3+build'},
  {...next,required_panel_features:app.required_panel_features},
  {...app,required_panel_features:next.required_panel_features}
 ])assert(validatePublishedManifest(altered).length>0);
});

test('Daily144 requires heading support without replacing signed Daily143',()=>{
 const previous=JSON.parse(fs.readFileSync(new URL('../dist/apps/daily-report/1.4.3/manifest.json',import.meta.url)));
 const next=JSON.parse(fs.readFileSync(new URL('../registry/apps.json',import.meta.url))).apps.find(a=>a.id==='daily-report');
 assert.equal(next.version,'1.4.4');
 assert.deepEqual(next.required_panel_features,[...previous.required_panel_features,dailyHeadingFeature]);
 assert.deepEqual(validatePublishedManifest(next),[]);
 assert(validatePublishedManifest({...next,required_panel_features:previous.required_panel_features}).length>0);
 assert(validatePublishedManifest({...previous,required_panel_features:next.required_panel_features}).length>0);
});
