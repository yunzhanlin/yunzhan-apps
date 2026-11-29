import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
const base=root+'applications/redis/8.2.11-compat3/';
const sha=b=>createHash('sha256').update(b).digest('hex');
test('current Redis AOF package binds complete dual-native programme builds and independent original expiry proof',()=>{
 const r=JSON.parse(fs.readFileSync(base+'release.json'));
 assert.equal(r.application_version,'8.2.11-compat3');assert.equal(r.required_panel_feature,'redis-aof-transaction-replay-v1');assert.equal(r.panel_version,'0.1.0-dev.728-m808');
 assert.equal(r.programme_tag,'v'+r.panel_version);assert.equal(r.programme_repository,'yunzhanlin/yzpanel');
 assert.equal(r.complete_source_archive.source_files,4389);assert.equal(Object.keys(r.overlay_files).length,46);
 for(const [name,expected] of Object.entries(r.overlay_files)){
  assert(!name.startsWith('/')&&!name.split('/').includes('..'));assert.equal(sha(fs.readFileSync(base+'source/'+name)),expected,name);
 }
 for(const arch of ['arm64','amd64']){const a=r.programme_archives[arch];assert.equal(a.archive,'panel-'+r.panel_version+'-linux-'+arch+'.tar.gz');assert.equal(a.build_exit,0);assert.equal(a.inputs_sha256,r.complete_source_archive.inputs_sha256);assert.match(a.sha256,/^[a-f0-9]{64}$/);}
 assert.equal(sha(fs.readFileSync(base+'panel-release-signing.pub')),r.official_programme_publisher_key_sha256);
 for(const name of ['native_root_regressions_passed','native_original_AOF_copy_replay_passed'])assert.deepEqual(r[name],['arm64','amd64']);
 for(const name of ['native_original_absolute_expiry_preserved','default_user_remains_disabled_and_app_admin_denial_tested','serving_unit_configuration_remains_read_only','review_overlay_requires_complete_source_archive'])assert.equal(r[name],true);
 assert.equal(r.native_mobile_apps_in_scope,false);assert.equal(r.all40_commercial_accepted,false);
 execFileSync('git',['apply','--check','--directory=panel-integration',base+'implementation.patch'],{cwd:root,stdio:'pipe'});
});
