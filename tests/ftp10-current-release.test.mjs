import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {ftpCurrentErrors} from '../tools/ftp-current-contract.mjs';
import {catalogBeforeFTP10, registryBeforeFTP10, verifiedFTP10Predecessor} from '../tools/ftp10-predecessor.mjs';

const read = (path) => readFileSync(new URL('../' + path, import.meta.url));
const parsed = (path) => JSON.parse(read(path));

test('FTP account workspace binds the exact signed manifest and unchanged other applications', () => {
  const previous = verifiedFTP10Predecessor();
  const catalogue = parsed('registry/reviewed-catalogs/before-NFS134-candidate-20261130/dist/catalog-v1.json');
  const registry = parsed('registry/reviewed-catalogs/before-NFS134-candidate-20261130/registry/candidate-apps.json');
  assert.deepEqual(catalogBeforeFTP10(catalogue), previous.catalogue);
  assert.deepEqual(registryBeforeFTP10(registry), previous.registry);
  for (const change of [
    a => {a.apps.find(x => x.id === 'nfs-manager').summary += ' changed';},
    a => {a.apps.find(x => x.id === 'pure-ftpd').sha256 = '0'.repeat(64);},
    a => {a.apps.reverse();},
    a => {a.generated_at = '2001-01-01T00:00:00Z';},
  ]) {
    const altered = structuredClone(catalogue);
    change(altered);
    assert.throws(() => catalogBeforeFTP10(altered));
  }
});

test('FTP account workspace rejects absent or reordered required features and a foreign module', () => {
  const manifest = parsed('applications/pure-ftpd/1.0.54-compat10/manifest.json');
  assert.deepEqual(ftpCurrentErrors(manifest), []);
  for (const change of [
    a => delete a.required_panel_features,
    a => a.required_panel_features.reverse(),
    a => a.required_panel_features.pop(),
    a => a.delivery.target = 'foreign',
    a => a.uninstall.preserve_data = false,
    a => a.capabilities.push('extra'),
  ]) {
    const bad = structuredClone(manifest);
    change(bad);
    assert(ftpCurrentErrors(bad).length);
  }
});

test('FTP account workspace compiles from indexed signed programme sources on both Linux architectures', () => {
  const binding = parsed('applications/pure-ftpd/1.0.54-compat10/release.json');
  const sha = (path) => createHash('sha256').update(read(path)).digest('hex');
  assert.equal(binding.manifest_sha256, sha('applications/pure-ftpd/1.0.54-compat10/manifest.json'));
  assert.equal(binding.native_ftp_tests_passed_each_arch, 17);
  assert.equal(binding.native_ftp_tests_skipped, 0);
  assert.equal(binding.complete_source_archive.inputs_sha256, binding.source_inputs_sha256);
  for (const arch of ['amd64', 'arm64']) {
    const archive = binding.programme_archives[arch];
    assert.equal(archive.inputs_sha256, binding.source_inputs_sha256);
    assert.equal(archive.build_exit, 0);
    assert(archive.archive.endsWith('-linux-' + arch + '.tar.gz'));
  }
  assert.equal(Object.keys(binding.overlay_files).length, 57);
  for (const [name, digest] of Object.entries(binding.overlay_files)) {
    assert.equal(sha('applications/pure-ftpd/1.0.54-compat10' + '/source/' + name), digest);
  }
});
