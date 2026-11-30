import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validateManifest} from '../tools/lib.mjs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function signedCatalog(prefix) {
  const body = read(prefix+'dist/catalog-v1.json');
  const pub = read(prefix+'signatures/catalog-v1.pub.pem');
  const sig = read(prefix+'signatures/catalog-v1.sig').toString().trim();
  assert.equal(sha(pub),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
  assert(verify(null,body,createPublicKey(pub),Buffer.from(sig,'base64')));
  return JSON.parse(body).apps;
}
test('Docker candidate changes only its signed entry and binds the reviewed engine', () => {
  const current = signedCatalog('registry/reviewed-catalogs/after-Docker29101-candidate-before-MySQL84131-20261130/');
  const live = signedCatalog('candidate/');
  const prior = signedCatalog('registry/reviewed-catalogs/after-FileMonitor142-candidate-before-Docker29101-20261130/');
  assert.equal(current.length,40);
  assert.deepEqual(current.filter(a=>a.id!=='docker-manager'),prior.filter(a=>a.id!=='docker-manager'));
  const app=current.find(a=>a.id==='docker-manager');
  const raw=read('candidate/dist/apps/docker-manager/29.10.1-compat1/manifest.json');
  assert.deepEqual(live.find(a=>a.id==='docker-manager'),app);
  assert.equal(app.version,'29.10.1-compat1');
  assert.equal(sha(raw),app.sha256);
  const manifest=JSON.parse(raw);
  assert.deepEqual(validateManifest(manifest),[]);
  assert.deepEqual(manifest.required_panel_features,['docker-container-metrics-v1','docker-engine-29101-v1']);
  manifest.required_panel_features.pop();
  assert.notDeepEqual(validateManifest(manifest),[]);
  const old=read('candidate/dist/apps/docker-manager/1-compat2/manifest.json');
  assert.equal(sha(old),prior.find(a=>a.id==='docker-manager').sha256);
});
