import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validateManifest} from '../tools/lib.mjs';

const root = new URL('../', import.meta.url);
const read = (file) => readFileSync(new URL(file,root));
const sha = (value) => createHash('sha256').update(value).digest('hex');
const release = JSON.parse(read('applications/file-monitor/1.4.2/release.json'));
const prefix = '';
const previous = 'registry/reviewed-catalogs/before-FileMonitor142-stable-on-RabbitMQ440-20261201/';
const published = 'registry/reviewed-catalogs/after-FileMonitor142-stable-on-RabbitMQ440-20261201/';
const manifestPath = 'dist/apps/file-monitor/1.4.2/manifest.json';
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

test('File Monitor 1.4.2 publication changes one signed entry and retains the original inventory', () => {
  const before = signedCatalog(previous);
  const current = signedCatalog(published);
  assert.equal(before.apps.length,40);
  assert.equal(current.apps.length,40);
  assert.deepEqual(current.apps.filter(a=>a.id!=='file-monitor'), before.apps.filter(a=>a.id!=='file-monitor'));
  for (const old of before.apps) {
    const path = 'dist/apps/'+old.id+'/'+old.version+'/manifest.json';
    assert.equal(sha(read(prefix+path)),old.sha256);
  }
  const app = current.apps.find(app=>app.id==='file-monitor');
  assert.equal(app.version,'1.4.2');
  assert.equal(app.sha256,'445eb64dece26468d6b357a8b9f378f3afcde6331bfae905ca54bf6b30674c04');
  assert.equal(sha(read(prefix+manifestPath)),app.sha256);
  assert.equal(sha(read('applications/file-monitor/1.4.2/manifest.json')),app.sha256);
});

test('File Monitor 1.4.2 accepts exact store-update support and preserves the complete-programme source binding', () => {
  const manifest = JSON.parse(read(prefix+manifestPath));
  assert.deepEqual(validateManifest(manifest),[]);
  for (const mutate of [
    m=>m.required_panel_features.pop(),
    m=>m.required_panel_features[0]='platform-maintenance-fleet-check-v1',
    m=>m.delivery.target='foreign',
    m=>m.version='1.4.2-preview',
    m=>m.health.target='/api/app-modules/site-diagnosis',
  ]) {
    const edited=structuredClone(manifest);
    mutate(edited);
    assert(validateManifest(edited).length>0);
  }
  assert.deepEqual(manifest.required_panel_features,release.required_panel_features);
  assert.equal(release.native_file_monitor_tests_passed_each_arch,19);
  assert.equal(release.native_file_monitor_tests_skipped,0);
  assert.equal(release.complete_source_archive.inputs_sha256,release.source_inputs_sha256);
  assert.equal(Object.keys(release.overlay_files).length,30);
  for (const [name,digest] of Object.entries(release.overlay_files))
    assert.equal(sha(read('applications/file-monitor/1.4.2/source/'+name)),digest,name);
});
