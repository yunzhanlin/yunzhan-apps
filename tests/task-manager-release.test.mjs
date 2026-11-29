import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import{createHash}from'node:crypto';import{fileURLToPath}from'node:url';import os from'node:os';import{execFileSync}from'node:child_process';
const root=fileURLToPath(new URL('../applications/task-manager/1.3.2/',import.meta.url)),sha=x=>createHash('sha256').update(x).digest('hex');
test('Task132 supplies real process, inventory, UI and identity tests from the complete published programme',()=>{
 const r=JSON.parse(fs.readFileSync(path.join(root,'release.json')));assert.equal(r.application,'task-manager');assert.equal(r.application_version,'1.3.2');assert.equal(r.panel_version,'0.1.0-dev.732-m808');assert.equal(r.programme_tag,'v'+r.panel_version);assert.equal(r.programme_repository,'yunzhanlin/yzpanel');assert.deepEqual(r.required_panel_features,['task-openssh-inventory-v1']);
 assert.equal(r.complete_source_archive.source_files,4392);assert.equal(r.complete_source_archive.inputs_sha256,'c87dbc849191361657744cae60dd17d2d1099198a678d9432148a9af8937c655');assert.equal(Object.keys(r.overlay_files).length,31);assert.equal(r.review_overlay_requires_complete_source_archive,true);
 for(const name of['internal/core/task_inventory.go','internal/core/task_termination.go','internal/executor/app_task_inventory_linux.go','internal/executor/app_task_ssh_linux.go','internal/executor/app_task_sysv_linux.go','internal/executor/app_task_core_native_linux_test.go','web/src/TaskHostInventory.vue','web/src/taskManager.ts','scripts/test-task-manager.mjs'])assert(Object.hasOwn(r.overlay_files,name));
 for(const[name,digest]of Object.entries(r.overlay_files)){const p=path.join(root,'source',name),s=fs.lstatSync(p);assert(s.isFile()&&!s.isSymbolicLink());assert.equal(sha(fs.readFileSync(p)),digest,name);}
 const actual=[];function scan(p,base=''){for(const name of fs.readdirSync(p)){const q=path.join(p,name),rel=base?base+'/'+name:name,s=fs.lstatSync(q);assert(!s.isSymbolicLink());if(s.isDirectory())scan(q,rel);else actual.push(rel)}}scan(path.join(root,'source'));assert.deepEqual(actual.sort(),Object.keys(r.overlay_files).sort());
 assert.equal(sha(fs.readFileSync(path.join(root,'panel-release-signing.pub'))),r.official_programme_publisher_key_sha256);assert.equal(r.official_programme_publisher_key_sha256,'020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f');
 for(const arch of['amd64','arm64']){const a=r.programme_archives[arch];assert.equal(a.archive,'panel-'+r.panel_version+'-linux-'+arch+'.tar.gz');assert.equal(a.build_exit,0);assert.equal(a.inputs_sha256,r.complete_source_archive.inputs_sha256);assert.match(a.sha256,/^[a-f0-9]{64}$/);assert(a.bytes>30000000);}
 assert.deepEqual(r.native_normal_programme_upgrade_and_preservation_passed,['arm64','amd64']);assert.equal(r.new_Task132_stable_package_store_installation_completed,false);assert.equal(r.online_Task132_advanced_inventory_acceptance_completed,false);assert.equal(r.native_mobile_apps_in_scope,false);
});

test('the review patch reconstructs all exact implementation files from pinned original SDK bytes',()=>{
 const r=JSON.parse(fs.readFileSync(path.join(root,'release.json'))),repo=path.resolve(root,'../../..');
 assert.deepEqual(Object.keys(r.base_source_files).sort(),Object.keys(r.overlay_files).sort());
 const temporary=fs.mkdtempSync(path.join(os.tmpdir(),'yunzhan-task132-patch-'));
 try{
  for(const name of Object.keys(r.overlay_files)){
   assert(!path.isAbsolute(name)&&!name.split('/').includes('..'));
   const original=path.join(repo,r.base_source_prefix,name),digest=r.base_source_files[name];
   if(digest===null){assert(!fs.existsSync(original));continue;}
   assert(fs.lstatSync(original).isFile()&&!fs.lstatSync(original).isSymbolicLink());const bytes=fs.readFileSync(original);assert.equal(sha(bytes),digest,name);
   const dest=path.join(temporary,name);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,bytes);
  }
  const patch=path.join(root,'implementation.patch');
  execFileSync('git',['apply','--check','--whitespace=nowarn',patch],{cwd:temporary,stdio:'pipe'});
  execFileSync('git',['apply','--whitespace=nowarn',patch],{cwd:temporary,stdio:'pipe'});
  for(const[name,digest]of Object.entries(r.overlay_files))assert.equal(sha(fs.readFileSync(path.join(temporary,name))),digest,name);
 }finally{fs.rmSync(temporary,{recursive:true,force:true})}
});
