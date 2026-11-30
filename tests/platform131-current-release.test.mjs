import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validateManifest} from '../tools/lib.mjs';

const root = new URL('../', import.meta.url);
const read = (file) => readFileSync(new URL(file,root));
const sha = (value) => createHash('sha256').update(value).digest('hex');
const release = JSON.parse(read('applications/platform-ops/1.3.1/release.json'));
const prefix = release.application_catalogue_channel === 'candidate' ? 'candidate/' : '';
const snapshot = 'registry/reviewed-catalogs/before-Platform131-' + release.application_catalogue_channel + '-20261130/';
const manifestPath = 'dist/apps/platform-ops/1.3.1/manifest.json';
const originalKeyPin = '659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75';

function signedCatalog(directory) {
  const body = read(directory + 'dist/catalog-v1.json');
  const key = read(directory + 'signatures/catalog-v1.pub.pem');
  const signature = read(directory + 'signatures/catalog-v1.sig').toString().trim();
  assert.equal(sha(key), originalKeyPin);
  assert(verify(null, body, createPublicKey(key), Buffer.from(signature,'base64')));
  const bundle = JSON.parse(read(directory + 'signatures/catalog-v1.bundle.json'));
  assert.equal(bundle.catalog, body.toString());
  assert.equal(bundle.signature, signature);
  return JSON.parse(body);
}

test('Platform Ops 1.3.1 publication changes one signed entry and retains the original inventory', () => {
  const before = signedCatalog(snapshot);
  const current = signedCatalog(prefix);
  assert.equal(before.apps.length,40);
  assert.equal(current.apps.length,40);
  assert.deepEqual(current.apps.filter(a=>a.id!=='platform-ops'), before.apps.filter(a=>a.id!=='platform-ops'));
  for (const old of before.apps) {
    const path = 'dist/apps/'+old.id+'/'+old.version+'/manifest.json';
    assert.equal(sha(read(snapshot+path)),old.sha256);
    assert.equal(sha(read(prefix+path)),old.sha256);
  }
  const app = current.apps.find(app=>app.id==='platform-ops');
  assert.equal(app.version,'1.3.1');
  assert.equal(app.sha256,'ac1f9da58bd25e563ea2fdd6be43f071bfbe25823a7017eb41a69fb31be58ae5');
  assert.equal(sha(read(prefix+manifestPath)),app.sha256);
  assert.equal(sha(read('applications/platform-ops/1.3.1/manifest.json')),app.sha256);
});

test('Platform Ops 1.3.1 accepts exact store-update support and preserves the complete-programme source binding', () => {
  const manifest = JSON.parse(read(prefix+manifestPath));
  assert.deepEqual(validateManifest(manifest),[]);
  for (const mutate of [
    m=>m.required_panel_features.pop(),
    m=>m.required_panel_features.reverse(),
    m=>m.delivery.target='foreign',
    m=>m.version='1.3.1-preview',
  ]) {
    const edited=structuredClone(manifest);
    mutate(edited);
    assert(validateManifest(edited).length>0);
  }
  assert.deepEqual(manifest.required_panel_features,release.required_panel_features);
  assert(release.actual_candidate_real_two_host_browser_verification.real_browser_controls);
  assert.equal(release.actual_candidate_real_two_host_browser_verification.actual_tls_peers,2);
  assert.equal(release.complete_source_archive.inputs_sha256,release.source_inputs_sha256);
  assert.equal(Object.keys(release.source_files).length,24);
  for (const [name,digest] of Object.entries(release.source_files))
    assert.equal(sha(read('applications/platform-ops/1.3.1/source/'+name)),digest,name);
});
