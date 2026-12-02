import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validatePublishedManifest } from '../tools/build.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const previous = read('../dist/apps/platform-ops/1.3.4/manifest.json');
const current = read('../registry/apps.json').apps.find(app => app.id === 'platform-ops');

test('Platform Ops 1.3.5 preserves the fleet capabilities and requires the Swap handler', () => {
  assert.equal(current.version, '1.3.5');
  assert.deepEqual(current.required_panel_features, [...previous.required_panel_features, 'platform-swap-alerts-v1']);
  assert.deepEqual(current.compatibility, previous.compatibility);
  assert.deepEqual(validatePublishedManifest(current), []);
  assert.deepEqual(validatePublishedManifest(previous), []);
  for (const invalid of [
    { ...current, required_panel_features: previous.required_panel_features },
    { ...previous, required_panel_features: current.required_panel_features },
    { ...current, version: '1.3.5-compat1' },
    { ...current, id: 'other-app', delivery: { ...current.delivery, target: 'other-app' } },
  ]) {
    assert(validatePublishedManifest(invalid).length > 0);
  }
});
