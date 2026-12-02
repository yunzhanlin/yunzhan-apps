import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validatePublishedManifest } from '../tools/build.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const original = read('../dist/apps/platform-ops/1.3.5/manifest.json');
const current = read('../registry/apps.json').apps.find(app => app.id === 'platform-ops');

test('Platform Ops lifecycle release retains the earlier handlers and requires its own implementation', () => {
  assert.equal(current.version, '1.3.6');
  assert.deepEqual(current.compatibility, original.compatibility);
  assert.deepEqual(current.required_panel_features, [...original.required_panel_features, 'platform-host-alert-lifecycle-v1']);
  assert.deepEqual(validatePublishedManifest(original), []);
  assert.deepEqual(validatePublishedManifest(current), []);
  for (const invalid of [
    { ...current, required_panel_features: original.required_panel_features },
    { ...original, required_panel_features: current.required_panel_features },
    { ...current, version: '1.3.6-compat1' },
    { ...current, delivery: { ...current.delivery, target: 'daily-report' } },
  ]) assert.notEqual(validatePublishedManifest(invalid).length, 0);
});
