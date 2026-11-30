import assert from 'node:assert/strict';
import {createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';

const oldRoot = 'registry/reviewed-catalogs/before-FTP10-candidate-20261130/';
const prefix = 'candidate/';
const version = '1.0.54-compat10';
const read = (name) => readFileSync(new URL('../' + name, import.meta.url));
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function verifiedFTP10Predecessor() {
  const bytes = read(oldRoot + prefix + 'dist/catalog-v1.json');
  const key = read(oldRoot + prefix + 'signatures/catalog-v1.pub.pem');
  const sig = read(oldRoot + prefix + 'signatures/catalog-v1.sig').toString().trim();
  const bundle = JSON.parse(read(oldRoot + prefix + 'signatures/catalog-v1.bundle.json'));
  assert.equal(sha(bytes), '9bca79457d19555db60de76fcaf33ee50cb2fa8bf227e47f6aa6d7ba61eaa0d9');
  assert.equal(sha(key), '659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
  assert.equal(bundle.catalog, bytes.toString());
  assert.equal(bundle.signature, sig);
  assert(verify(null, bytes, key, Buffer.from(sig, 'base64')));

  const catalogue = JSON.parse(bytes);
  assert.equal(catalogue.apps.length, 40);
  assert.equal(new Set(catalogue.apps.map((app) => app.id)).size, 40);
  for (const app of catalogue.apps) {
    const manifestPath = prefix + 'dist/apps/' + app.id + '/' + app.version + '/manifest.json';
    const manifest = read(oldRoot + manifestPath);
    assert.equal(sha(manifest), app.sha256);
    const parsed = JSON.parse(manifest);
    assert.equal(parsed.id, app.id);
    assert.equal(parsed.version, app.version);
  }
  assert.equal(catalogue.apps.find((app) => app.id === 'pure-ftpd').version, '1.0.54-compat9');
  assert.equal(catalogue.apps.find((app) => app.id === 'nfs-manager').version, '1.3.3');
  const rawRegistry = read(oldRoot + 'registry/candidate-apps.json');
  assert.equal(sha(rawRegistry), 'c7ea64379a73f18479ea5c6babb5d670cc09e7bbe7e29d413b18ac87b01a572b');
  return {catalogue, registry: JSON.parse(rawRegistry)};
}

function newManifest() {
  const bytes = read('applications/pure-ftpd/' + version + '/manifest.json');
  assert.equal(sha(bytes), '7f6fdc95c3110cb4de2f6d0b74e56810872470343e42f9f36241687c51182b58');
  return {manifest: JSON.parse(bytes), digest: sha(bytes)};
}

function compareSuccessor(current, previous, expected) {
  const {apps, generated_at, ...header} = current;
  const {apps: oldApps, generated_at: oldTimestamp, ...oldHeader} = previous;
  assert.deepEqual(header, oldHeader);
  assert(Date.parse(generated_at) >= Date.parse(oldTimestamp));
  assert.deepEqual(apps.map((app) => app.id), oldApps.map((app) => app.id));
  assert.deepEqual(apps.map((app) => app.id === 'pure-ftpd' ? expected : app),
    oldApps.map((app) => app.id === 'pure-ftpd' ? expected : app));
  assert.deepEqual(apps.find((app) => app.id === 'pure-ftpd'), expected);
}

export function catalogBeforeFTP10(current) {
  if (current.apps?.find((app) => app.id === 'pure-ftpd')?.version !== version) return current;
  const {catalogue} = verifiedFTP10Predecessor();
  const {manifest, digest} = newManifest();
  const {delivery, required_panel_features, compatibility, health, uninstall, schema_version, ...metadata} = manifest;
  const expected = {...metadata, provider: delivery.provider, target: delivery.target,
    manage_route: delivery.manage_route, package_url: 'https://raw.githubusercontent.com/yunzhanlin/yunzhan-apps/refs/heads/codex/app-candidate/candidate/dist/apps/pure-ftpd/1.0.54-compat10/manifest.json', sha256: digest};
  compareSuccessor(current, catalogue, expected);
  return catalogue;
}

export function registryBeforeFTP10(current) {
  if (current.apps?.find((app) => app.id === 'pure-ftpd')?.version !== version) return current;
  const {registry} = verifiedFTP10Predecessor();
  compareSuccessor(current, registry, newManifest().manifest);
  return registry;
}
