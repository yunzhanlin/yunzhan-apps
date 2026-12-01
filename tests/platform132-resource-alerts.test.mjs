import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validatePublishedManifest } from '../tools/build.mjs';

const bytes = file => readFileSync(new URL(file, import.meta.url));
const manifest = JSON.parse(bytes('../applications/platform-ops/1.3.2/manifest.json'));

test('Platform Ops 1.3.2 requires the three exact compiled handlers', () => {
  assert.deepEqual(validatePublishedManifest(manifest), []);
  for (const mutate of [
    app => app.required_panel_features.pop(),
    app => app.required_panel_features.reverse(),
    app => app.version = '1.3.2-preview',
    app => app.version = '1.3.1',
    app => app.id = 'user-manager',
    app => app.delivery.manage_route = 'security',
  ]) {
    const changed = structuredClone(manifest);
    mutate(changed);
    assert(validatePublishedManifest(changed).length > 0);
  }
});

test('published package bytes match the reviewable application manifest', () => {
  assert.deepEqual(bytes('../applications/platform-ops/1.3.2/manifest.json'), bytes('../dist/apps/platform-ops/1.3.2/manifest.json'));
});
