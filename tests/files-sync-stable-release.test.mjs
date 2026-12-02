import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sha256, validateManifest } from '../tools/lib.mjs';

const load = path => readFileSync(new URL('../' + path, import.meta.url));
const manifestPath = 'dist/apps/files-sync/2.0.2/manifest.json';

test('Files Sync offers signed 2.0.3 and retains published predecessors', () => {
  const manifest = load("dist/apps/files-sync/2.0.3/manifest.json");
  const published = JSON.parse(load('dist/catalog-v1.json')).apps.find(app => app.id === 'files-sync');
  assert.equal(published.version, '2.0.3');
  assert.equal(published.sha256, sha256(manifest));
  assert.equal(sha256(load('dist/apps/files-sync/1.9.0/manifest.json')),
    '91247feba47646b61adf2d66be6442fd07c2aad0f5366f35d7f1462811661543');
  assert.deepEqual(validateManifest(JSON.parse(manifest)), []);
});

test('Files Sync stable requires both handlers and the fixed native delivery and retention policies', () => {
  const manifest = JSON.parse(load(manifestPath));
  const features = manifest.required_panel_features;
  assert.deepEqual(features, ['files-sync-root-independent-backup-v1', 'files-sync-unpublished-retention-v1']);
  for (const change of [
    { id: 'file-monitor' },
    { version: '2.0.2-compat1' },
    { required_panel_features: undefined },
    { required_panel_features: [features[0]] },
    { required_panel_features: [features[1], features[1]] },
    { required_panel_features: [...features].reverse() },
    { delivery: { ...manifest.delivery, manage_route: 'security' } },
    { delivery: { ...manifest.delivery, target: 'user-manager' } },
    { uninstall: { ...manifest.uninstall, preserve_data: false } },
    { compatibility: { ...manifest.compatibility, architectures: ['amd64'] } },
  ]) {
    const changed = { ...manifest, ...change };
    assert(validateManifest(changed).some(message => message.startsWith('Files Sync requires')), change);
  }
});

test('saved plan preview requires the exact feature on 2.0.3', () => {
  const manifest = JSON.parse(load('dist/apps/files-sync/2.0.3/manifest.json'));
  const original = JSON.parse(load(manifestPath));
  assert.deepEqual(manifest.required_panel_features, [...original.required_panel_features, 'files-sync-saved-plan-preview-v1']);
  assert.deepEqual(validateManifest(manifest), []);
  for (const unusable of [
    {...original, required_panel_features: manifest.required_panel_features},
    {...manifest, required_panel_features: original.required_panel_features},
    {...manifest, id: 'file-monitor'},
  ]) assert(validateManifest(unusable).length>0);
});
