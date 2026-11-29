import {taskPredecessorRoot,verifiedTaskPredecessor} from '../tools/task-predecessor.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,access} from 'node:fs/promises';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {ACTIVE_APPLICATION_COUNT,RETIRED_PHP_IDS} from '../tools/active-apps.mjs';
const read=p=>readFile(new URL('../'+p,import.meta.url));
const json=async p=>JSON.parse(await read(p));
const sha=b=>createHash('sha256').update(b).digest('hex');
test('active signed channels retain exactly forty PHP8-plus apps with only the separately versioned Redis and Daily revisions changed',async()=>{
 assert.equal(ACTIVE_APPLICATION_COUNT,40);assert.equal(RETIRED_PHP_IDS.length,10);
 const key=await read('signatures/catalog-v1.pub.pem');
 assert.equal(sha(key),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
 verifiedTaskPredecessor();
 for(const prefix of[taskPredecessorRoot]){
  const raw=await read(prefix+'dist/catalog-v1.json'),catalog=JSON.parse(raw),before=await json('tests/fixtures/before-php8-retirement/dist/catalog-v1.json');
  assert.equal(catalog.apps.length,40);assert.equal(new Set(catalog.apps.map(a=>a.id)).size,40);
  // The immutable pre-retirement fixture stays intact. This separately tested
  // Redis and Daily revisions have independent manifests and capability bindings.
  const expected=before.apps.filter(a=>!RETIRED_PHP_IDS.includes(a.id));
  const oldRedis=expected.find(a=>a.id==='redis'),redis=catalog.apps.find(a=>a.id==='redis');
  assert.equal(oldRedis.version,'8.2.10-compat1');
  assert.equal(redis.version,'8.2.11-compat3');assert.equal(redis.target,'redis-8.2.11');
  assert.equal(redis.sha256,'fd023315b7a5a3daffce364b70997ccf3150c6be2ffdcaec84f485e747da0e54');
  const oldDaily=expected.find(a=>a.id==='daily-report'),daily=catalog.apps.find(a=>a.id==='daily-report');
  assert.equal(oldDaily.version,'1.4.0');assert.equal(daily.version,'1.4.2');assert.equal(daily.target,'daily-report');assert.equal(daily.provider,'panel-module');assert.equal(daily.manage_route,'app-modules');
  assert.equal(daily.sha256,'5302f386993adf41cd9a11ce2f8ad09522dfc552f627fb7ccd6b3fe8266b9e34');
  const dailyManifest=await json(prefix+'dist/apps/daily-report/1.4.2/manifest.json');assert.deepEqual(dailyManifest.required_panel_features,['daily-report-schedule-v1','daily-report-outbound-workspace-v1']);
  assert.deepEqual(catalog.apps.map(a=>a.id==='redis'?oldRedis:a.id==='daily-report'?oldDaily:a),expected);
  const signature=(await read(prefix+'signatures/catalog-v1.sig')).toString().trim();
  assert(verify(null,raw,createPublicKey(key),Buffer.from(signature,'base64')));
  for(const id of RETIRED_PHP_IDS){assert(!catalog.apps.some(a=>a.id===id));await assert.rejects(access(new URL('../'+prefix+'dist/apps/'+id,import.meta.url)));}
  for(const app of catalog.apps)assert.equal(sha(await read(prefix+'dist/apps/'+app.id+'/'+app.version+'/manifest.json')),app.sha256);
  for(const id of['php-80','php-81','php-82','php-83','php-84','php-85'])assert(catalog.apps.some(a=>a.id===id));
 }
});
