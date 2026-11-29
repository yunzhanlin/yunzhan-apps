import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {publisherClockMember,originalPublisherClockSHA,correctedPublisherClockSHA,correctPublisherClockFixture,originalPublisherClockFixture,reviewedPublisherClockReplacement} from '../tools/php-publication-clock-fixture-ci.mjs';
import {verifyRuntimeMemoryWaitCISource} from '../tools/run-runtime-memory-wait-ci.mjs';
import {verifyPHPPublisherCISource} from '../tools/run-php-publisher-ci.mjs';
const repo=fileURLToPath(new URL('../',import.meta.url)),source=repo+'panel-integration-runtime-memory-wait';
const sha=v=>createHash('sha256').update(v).digest('hex'),raw=fs.readFileSync(source+'/'+publisherClockMember);
function directory(t){fs.mkdirSync(repo+'.local',{recursive:true});const d=fs.mkdtempSync(repo+'.local/publisher-clock-test-');fs.chmodSync(d,0o700);t.after(()=>fs.rmSync(d,{recursive:true}));return d;}
test('one captured fixture clock reverses to every original assertion and timestamp guard byte',()=>{
 assert.equal(sha(raw),originalPublisherClockSHA);const next=correctPublisherClockFixture(raw);assert.equal(sha(next),correctedPublisherClockSHA);assert(originalPublisherClockFixture(next).equals(raw));
 for(const text of ['first != second','!reflect.DeepEqual(before, runtimePublicationCoreSnapshot(t, s))','unbound original or publisher admitted','invalid inventory clock accepted','old unpublished protocol was weakened'])assert(next.includes(text));
});
test('changed assertions, production code and unknown corrected files are rejected',()=>{
 for(const bad of [Buffer.concat([raw,Buffer.from('\n')]),Buffer.from(raw.toString().replace('first != second','false')),fs.readFileSync(source+'/internal/core/runtime_php_publication.go')])assert.throws(()=>correctPublisherClockFixture(bad));
 assert.throws(()=>originalPublisherClockFixture(Buffer.concat([correctPublisherClockFixture(raw),Buffer.from('\n')])));
});
test('both independently frozen full source trees remain intact around private fixture creation',t=>{
 for(const [scope,verify]of [['panel-integration-runtime-memory-wait',verifyRuntimeMemoryWaitCISource],['panel-integration-php-publisher',verifyPHPPublisherCISource]]){
  const root=repo+scope,index=verify(root),d=directory(t),v=reviewedPublisherClockReplacement(root,d,index);
  assert.equal(v.target,root+'/'+publisherClockMember);assert.equal(sha(fs.readFileSync(v.replacement)),correctedPublisherClockSHA);assert.equal(fs.lstatSync(v.replacement).mode&511,0o600);
  assert.equal(sha(fs.readFileSync(v.target)),originalPublisherClockSHA);assert.deepEqual(verify(root),index);assert.throws(()=>reviewedPublisherClockReplacement(root,d,index));
 }
});
test('foreign indices, source roots and unsafe output directories refuse before writing',t=>{
 const index=JSON.parse(fs.readFileSync(source+'/source-sha256.json')),d=directory(t),changed=structuredClone(index);changed.files[publisherClockMember]='0'.repeat(64);
 assert.throws(()=>reviewedPublisherClockReplacement(source,d,changed));assert.deepEqual(fs.readdirSync(d),[]);
 fs.chmodSync(d,0o755);assert.throws(()=>reviewedPublisherClockReplacement(source,d,index));fs.chmodSync(d,0o700);
 const link=d+'/linked';fs.symlinkSync(d,link);assert.throws(()=>reviewedPublisherClockReplacement(source,link,index));assert.throws(()=>reviewedPublisherClockReplacement(d,d,index));
});
test('preexisting links and hardlinks at the output never replace another inode',t=>{
 const index=JSON.parse(fs.readFileSync(source+'/source-sha256.json'));
 for(const hard of [false,true]){const d=directory(t),foreign=d+'/foreign',target=d+'/reviewed-php-publication-clock_test.go';fs.writeFileSync(foreign,'retained');if(hard)fs.linkSync(foreign,target);else fs.symlinkSync(foreign,target);const before=fs.statSync(foreign);assert.throws(()=>reviewedPublisherClockReplacement(source,d,index));assert.equal(fs.readFileSync(foreign,'utf8'),'retained');assert.equal(fs.statSync(foreign).ino,before.ino);}
});
test('both complete CI runners expose the reviewed fixture and retain original strict source verification',()=>{
 const helper=fs.readFileSync(repo+'tools/php-publication-clock-fixture-ci.mjs','utf8');assert(helper.includes("assert.deepEqual(args,['test','-p','1','./...','-count=1'])"));assert(helper.includes('production_source_overrides:0'));assert(!helper.includes("'-run")&&!helper.includes('continue-on-error'));
 for(const name of ['run-runtime-memory-wait-ci.mjs','run-php-publisher-ci.mjs']){const text=fs.readFileSync(repo+'tools/'+name,'utf8');assert(text.includes('runReviewedPublisherClockSuite(go,args,source,verify'));assert(text.includes('fs.realpathSync(file) === file'));assert(text.includes('index.test_overrides, {}'));}
});
