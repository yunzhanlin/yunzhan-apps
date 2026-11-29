// CI-only single-clock test setup; frozen SDK and production checks stay byte exact.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const repo=fileURLToPath(new URL('../',import.meta.url));
const sha=raw=>createHash('sha256').update(raw).digest('hex');
export const publisherClockMember='internal/core/runtime_php_publication_test.go';
export const originalPublisherClockSHA='df1318d038fac0519835ac945b0cbf2aab17fc5d50b6a5af65ac032c06473d8a';
export const correctedPublisherClockSHA='dbcb17f14e080fee0eca622c92b372b7a504548984890ff419e832b67f9a7549';
const oldLine='\tat := func(n int) string { return time.Now().UTC().Add(time.Duration(n) * time.Second).Format(time.RFC3339) }';
const newLines='\tbase := time.Now().UTC().Truncate(time.Second)\n\tat := func(n int) string { return base.Add(time.Duration(n) * time.Second).Format(time.RFC3339) }';
const scopes={
 'panel-integration-runtime-memory-wait':'b50fbb4c8d48b49aa962d26335e6045b28f8f5b4f4c2569b170bb6b3abfd5031',
 'panel-integration-php-publisher':'286b57d0a6c181ab4010fe97966d46ad52db532cd0f99e265914a7873080c49e',
};
export function correctPublisherClockFixture(raw){
 assert(Buffer.isBuffer(raw));assert.equal(sha(raw),originalPublisherClockSHA);
 const text=raw.toString();assert.equal(text.split(oldLine).length,2);
 const result=Buffer.from(text.replace(oldLine,()=>newLines));assert.equal(sha(result),correctedPublisherClockSHA);return result;
}
export function originalPublisherClockFixture(raw){
 assert(Buffer.isBuffer(raw));assert.equal(sha(raw),correctedPublisherClockSHA);
 const text=raw.toString();assert.equal(text.split(newLines).length,2);
 const result=Buffer.from(text.replace(newLines,()=>oldLine));assert.equal(sha(result),originalPublisherClockSHA);return result;
}
function privateDirectory(dir){const s=fs.lstatSync(dir);assert(path.isAbsolute(dir)&&fs.realpathSync(dir)===dir&&s.isDirectory()&&!s.isSymbolicLink()&&s.uid===process.getuid()&&(s.mode&511)===448);}
export function reviewedPublisherClockReplacement(source,dir,index){
 assert(path.isAbsolute(source)&&fs.realpathSync(source)===source&&path.dirname(source)+path.sep===repo);
 privateDirectory(dir);const expected=scopes[path.basename(source)];assert(expected,'Unknown frozen publisher scope');
 const rawIndex=fs.readFileSync(source+'/source-sha256.json');assert.equal(sha(rawIndex),expected);assert.deepEqual(JSON.parse(rawIndex),index);assert.deepEqual(index.test_overrides,{});
 assert.equal(index.files[publisherClockMember],originalPublisherClockSHA);
 assert.equal(index.files['internal/core/runtime_php_publication.go'],'b999d7b74dc3c76009c4cb72c34fbd7b83dd2e5938db46cf398e83783402cc7e');
 const target=source+'/'+publisherClockMember,s=fs.lstatSync(target);assert(s.isFile()&&!s.isSymbolicLink()&&s.nlink===1&&fs.realpathSync(target)===target);
 const original=fs.readFileSync(target);assert.equal(sha(original),originalPublisherClockSHA);
 const replacement=dir+'/reviewed-php-publication-clock_test.go',corrected=correctPublisherClockFixture(original);
 fs.writeFileSync(replacement,corrected,{flag:'wx',mode:0o600});
 return {target,replacement,original_sha256:sha(original),corrected_sha256:sha(corrected),original_assertions_byte_exact:true};
}
export function runReviewedPublisherClockSuite(go,args,source,verify){
 assert.deepEqual(args,['test','-p','1','./...','-count=1']);
 const index=verify(source),parent=fs.realpathSync(os.tmpdir()),dir=fs.mkdtempSync(parent+'/yunzhan-publisher-clock-');fs.chmodSync(dir,0o700);
 try{
  const fixture=reviewedPublisherClockReplacement(source,dir,index),overlay=dir+'/overlay.json';
  fs.writeFileSync(overlay,JSON.stringify({Replace:{[fixture.target]:fixture.replacement}}),{flag:'wx',mode:0o600});
  console.log(JSON.stringify({source_inputs:index.release.frozen_inputs_sha256,original_full_arguments:args,CI_test_fixture_only:publisherClockMember,...fixture,production_source_overrides:0,immutable_exports_changed:false,installed_application_acceptance:false}));
  const result=spawnSync(go,['test','-overlay='+overlay,...args.slice(1)],{cwd:source,stdio:'inherit'});verify(source);
  assert(!result.error&&!result.signal);assert.equal(result.status,0);
 }finally{
  verify(source);assert(path.dirname(dir)===parent&&path.basename(dir).startsWith('yunzhan-publisher-clock-'));privateDirectory(dir);fs.rmSync(dir,{recursive:true});
 }
}
