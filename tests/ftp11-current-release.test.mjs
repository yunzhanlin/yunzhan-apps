import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {ftpCurrentErrors} from '../tools/ftp-current-contract.mjs';

const root = new URL('../', import.meta.url);
const read = (file) => readFileSync(new URL(file,root));
const sha = (value) => createHash('sha256').update(value).digest('hex');
const release = JSON.parse(read('applications/pure-ftpd/1.0.54-compat11/release.json'));
const prefix = release.application_catalogue_channel === 'candidate' ? 'candidate/' : '';
const snapshot = 'registry/reviewed-catalogs/before-FTP11-' + release.application_catalogue_channel + '-20261130/';
const manifestPath = 'dist/apps/pure-ftpd/1.0.54-compat11/manifest.json';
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

test('Pure-FTPd compat11 publication changes one signed entry and retains the original inventory', () => {
  const before = signedCatalog(snapshot);
  const releaseCatalogue = release.application_catalogue_channel === 'candidate' ? prefix :
    'registry/reviewed-catalogs/before-MobileWeb140-stable-20261130/';
  const current = signedCatalog(releaseCatalogue);
  assert.equal(before.apps.length,40);
  assert.equal(current.apps.length,40);
  assert.deepEqual(current.apps.filter(a=>a.id!=='pure-ftpd'), before.apps.filter(a=>a.id!=='pure-ftpd'));
  for (const old of before.apps) {
    const path = 'dist/apps/'+old.id+'/'+old.version+'/manifest.json';
    assert.equal(sha(read(snapshot+path)),old.sha256);
    assert.equal(sha(read(prefix+path)),old.sha256);
  }
  const app = current.apps.find(app=>app.id==='pure-ftpd');
  assert.equal(app.version,'1.0.54-compat11');
  assert.equal(app.sha256,'22ac8bbb72c1c2e7b8e7b87a0f0937705bd97830c55985e6ca7b57903c81096a');
  assert.equal(sha(read(releaseCatalogue+manifestPath)),app.sha256);
  assert.equal(sha(read(prefix+manifestPath)),app.sha256);
  assert.equal(sha(read('applications/pure-ftpd/1.0.54-compat11/manifest.json')),app.sha256);
});

test('Pure-FTPd compat11 accepts exact store-update support and preserves the complete-programme source binding', () => {
  const manifest = JSON.parse(read(prefix+manifestPath));
  assert.deepEqual(ftpCurrentErrors(manifest),[]);
  for (const mutate of [
    m=>m.required_panel_features.pop(),
    m=>m.required_panel_features.reverse(),
    m=>m.delivery.target='foreign',
    m=>m.version='1.0.54-compat11-preview',
  ]) {
    const edited=structuredClone(manifest);
    mutate(edited);
    assert(ftpCurrentErrors(edited).length>0);
  }
  assert.deepEqual(manifest.required_panel_features,release.required_panel_features);
  assert.equal(release.native_ftp_tests_passed_each_arch,18);
  assert.equal(release.native_ftp_tests_skipped,0);
  assert.equal(release.complete_source_archive.inputs_sha256,release.source_inputs_sha256);
  assert.equal(Object.keys(release.overlay_files).length,58);
  for (const [name,digest] of Object.entries(release.overlay_files))
    assert.equal(sha(read('applications/pure-ftpd/1.0.54-compat11/source/'+name)),digest,name);
});
