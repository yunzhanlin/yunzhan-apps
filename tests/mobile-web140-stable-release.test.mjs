import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validateManifest} from '../tools/lib.mjs';

const root = new URL('../', import.meta.url);
const original = 'registry/reviewed-catalogs/before-MobileWeb140-stable-20261130/';
const digest = (value) => createHash('sha256').update(value).digest('hex');
const read = (path) => readFileSync(new URL(path, root));
const packagePath = (app) => 'dist/apps/' + app.id + '/' + app.version + '/manifest.json';

function signedCatalog(path) {
  const raw = read(path + 'dist/catalog-v1.json');
  const pub = read(path + 'signatures/catalog-v1.pub.pem');
  assert.equal(digest(pub), '659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
  const signature = read(path + 'signatures/catalog-v1.sig').toString().trim();
  assert(verify(null, raw, createPublicKey(pub), Buffer.from(signature, 'base64')));
  return JSON.parse(raw).apps;
}

test('Mobile Web promotion retains the original signature key and leaves the other 39 entries and old native package byte-identical', () => {
  const prior = signedCatalog(original);
  const current = signedCatalog('registry/reviewed-catalogs/after-MobileWeb140-stable-20261130/');
  assert.equal(prior.length, 40);
  assert.equal(current.length, 40);
  assert.deepEqual(current.filter(a => a.id !== 'mobile'), prior.filter(a => a.id !== 'mobile'));
  for (const app of prior) {
    assert.equal(digest(read(original + packagePath(app))), app.sha256);
    assert.equal(digest(read(packagePath(app))), app.sha256);
  }
  const mobile = current.find(a => a.id === 'mobile');
  assert.equal(mobile.version, '1.4.0');
  assert.equal(digest(read(packagePath(mobile))), '6b6f78237d29089c0be23ed3194fa401123876b79e56e374b8c7b80d2b00bb0f');
  assert.equal(mobile.sha256, digest(read(packagePath(mobile))));
});

test('the web delivery handler belongs to exactly Mobile Web 1.4.0 and its original managed route', () => {
  const manifest = JSON.parse(read('dist/apps/mobile/1.4.0/manifest.json'));
  assert.deepEqual(validateManifest(manifest), []);
  for (const changes of [
    {version: '1.4.0-compat1'},
    {required_panel_features: ['mobile-native-delivery-v132']},
    {required_panel_features: []},
    {id: 'website-analytics'},
    {delivery: {...manifest.delivery, target: 'user-manager'}},
    {delivery: {...manifest.delivery, manage_route: 'security'}},
  ]) {
    assert(validateManifest({...manifest, ...changes}).length > 0);
  }
  assert.deepEqual(validateManifest(JSON.parse(read('dist/apps/mobile/1.3.2/manifest.json'))), []);
});
