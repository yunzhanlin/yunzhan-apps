import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { sha256, validateManifest } from '../tools/lib.mjs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root));
const appPath = 'dist/apps/website-analytics/2.4.6/manifest.json';
const appBytes = read(appPath);
const app = JSON.parse(appBytes);

test('Website Analytics 2.4.6 uses the actual dual-architecture acceptance manifest', () => {
  const binding = JSON.parse(read('applications/website-analytics/2.4.6/release.json'));
  assert.equal(binding.manifest_sha256, 'e3250ba23b90485c5c4ff61aa5d316593b8f2788a0cc2f812ecb09eb71c03878');
  assert.equal(sha256(appBytes), binding.manifest_sha256);
  assert.deepEqual(appBytes, read('applications/website-analytics/2.4.6/manifest.json'));
  assert.deepEqual(app.required_panel_features, binding.required_panel_features);
  assert.equal(binding.panel_version, '0.1.0-dev.764-m808');
  assert.equal(binding.application_catalogue_channel, 'stable');
  assert.equal(binding.programme_archives.arm64.inputs_sha256, binding.complete_source_archive.inputs_sha256);
  assert.equal(binding.programme_archives.amd64.inputs_sha256, binding.complete_source_archive.inputs_sha256);
  assert.deepEqual(validateManifest(app), []);
});

test('Website Analytics 2.4.6 requires its full exact capability set', () => {
  const legacy = JSON.parse(read('dist/apps/website-analytics/2.3.1/manifest.json'));
  assert.deepEqual(validateManifest(legacy), []);
  const bad = [
    { ...app, required_panel_features: app.required_panel_features.slice(0, -1) },
    { ...app, required_panel_features: [...app.required_panel_features.slice(0, -1), app.required_panel_features[0]] },
    { ...app, required_panel_features: undefined },
    { ...app, version: '2.4.7' },
    { ...app, id: 'site-diagnosis' },
    { ...app, delivery: { ...app.delivery, manage_route: 'sites' } },
  ];
  for (const candidate of bad) assert(validateManifest(candidate).length > 0);
});
