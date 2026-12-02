import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validatePublishedManifest } from '../tools/build.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const older = read('../dist/apps/platform-ops/1.3.2/manifest.json');
const next = read('../registry/apps.json').apps.find(app => app.id === 'platform-ops');

test('Platform Ops 1.3.4 requires its own compiled load alerts and keeps previous capabilities', () => {
  assert.equal(next.version, '1.3.4');
  assert.deepEqual(next.required_panel_features, [...older.required_panel_features, 'platform-load-alerts-v2']);
  assert.deepEqual(next.compatibility, older.compatibility);
  assert.deepEqual(validatePublishedManifest(next), []);
  assert.deepEqual(validatePublishedManifest(older), []);
  for (const altered of [
    { ...next, required_panel_features: older.required_panel_features },
    { ...next, version: '1.3.4-compat1' },
    { ...older, required_panel_features: next.required_panel_features },
    { ...next, id: 'other-app', delivery: { ...next.delivery, target: 'other-app' } },
  ]) {
    assert(validatePublishedManifest(altered).length > 0);
  }
});
