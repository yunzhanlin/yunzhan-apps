import {schemaBeforeCountryCompatibility} from "./helpers/pre-country-schema.mjs";
import test from'node:test';import assert from'node:assert/strict';import fs from'node:fs';import{validateManifest}from'../tools/lib.mjs';
const old=JSON.parse(fs.readFileSync(new URL('../dist/apps/nginx-waf/2.5.2/manifest.json',import.meta.url))),feature='waf-country-signed-data-v1';
const candidate=()=>({...structuredClone(old),version:'2.6.0',required_panel_features:[feature],country_data_channel:{id:'dbip-country-lite-v1',format:1}});
test('country application preserves historical252 and requires exact independent260 handler',()=>{
 assert.deepEqual(validateManifest(old),[]);assert.deepEqual(validateManifest(candidate()),[]);
 const changes=[{version:'2.5.2'},{version:'2.6.0-preview'},{version:'2.6.0.0'},{version:'2.6.1'},{version:'2.7.0'},{id:'apache-waf'},{required_panel_features:[]},{required_panel_features:null},{required_panel_features:[feature,feature]},{required_panel_features:[feature,'waf-bound-health-v1']},{required_panel_features:['waf-bound-health-v1']},{delivery:{provider:'runtime',target:'nginx-waf',manage_route:'security'}},{delivery:{provider:'panel-module',target:'apache-waf',manage_route:'security'}},{delivery:{provider:'panel-module',target:'nginx-waf',manage_route:'app-modules'}},{country_data_channel:null},{country_data_channel:{id:'dbip-city-lite-v1',format:1}},{country_data_channel:{id:'dbip-country-lite-v1',format:2}},{geo_data_channel:{id:'dbip-city-lite-v1',format:1}}];
 for(const change of changes)assert(validateManifest({...candidate(),...change}).length,JSON.stringify(change));
 for(const key of['required_panel_features','country_data_channel']){const app=candidate();delete app[key];assert(validateManifest(app).length,key);}
 for(const extra of['url','public_key','script','download_url','path','fallback']){const app=candidate();app.country_data_channel[extra]='caller override';assert(validateManifest(app).length,extra);}
 for(const extra of['image','isolation']){const app=candidate();app.delivery[extra]='caller override';assert(validateManifest(app).length,extra);}
});
test('country schema binds mandatory feature channel and target without changing health252',()=>{
 const s=schemaBeforeCountryCompatibility(JSON.parse(fs.readFileSync(new URL('../schema/app.schema.json',import.meta.url)))),branches=s.allOf[0].then.oneOf;
 assert(s.properties.required_panel_features.items.enum.includes(feature));assert.equal(s.properties.country_data_channel.additionalProperties,false);
 const country=branches.find(v=>v.properties.id.const==='nginx-waf'&&v.properties.version.const==='2.6.0');assert(country.required.includes('country_data_channel'));assert.equal(country.properties.required_panel_features.items.const,feature);assert.equal(country.properties.delivery.properties.manage_route.const,'security');assert(country.not.required.includes('geo_data_channel'));
 const legacy=branches.find(v=>v.properties.id.const==='nginx-waf'&&v.properties.version.const==='2.5.2');assert.equal(legacy.properties.required_panel_features.items.const,'waf-bound-health-v1');
});

test('the separate Debian 12 application retains country data and requires the exact host matrix',()=>{
 const compatibility=JSON.parse(fs.readFileSync(new URL('../candidate/dist/apps/nginx-waf/2.6.1/manifest.json',import.meta.url)));
 assert.deepEqual(validateManifest(compatibility),[]);
 assert(validateManifest({...compatibility,required_panel_features:[feature]}).length);
 assert(validateManifest({...compatibility,compatibility:{...compatibility.compatibility,os:['debian-12']}}).length);
 assert(validateManifest({...compatibility,compatibility:{...compatibility.compatibility,architectures:['amd64']}}).length);
});

test('the Ubuntu LTS candidate has its own scope and preserves the existing country data channel', () => {
 const base=new URL('../candidate/dist/apps/nginx-waf/',import.meta.url);
 const previous=JSON.parse(fs.readFileSync(new URL('2.6.1/manifest.json',base)));
 const current=JSON.parse(fs.readFileSync(new URL('2.6.2/manifest.json',base)));
 assert.deepEqual(validateManifest(previous),[]);
 assert.deepEqual(validateManifest(current),[]);
 assert.deepEqual(current.compatibility.os,['debian-12','debian-13','ubuntu-22.04','ubuntu-24.04','ubuntu-26.04']);
 assert.deepEqual(current.compatibility.architectures,['amd64','arm64']);
 assert.deepEqual(current.country_data_channel,previous.country_data_channel);
 assert(validateManifest({...current, required_panel_features:previous.required_panel_features}).length);
 assert(validateManifest({...previous, compatibility:current.compatibility}).length);
 assert(validateManifest({...current, version:'2.6.3'}).length);
});
