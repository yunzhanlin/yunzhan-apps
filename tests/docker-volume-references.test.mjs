import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validateManifest } from '../tools/lib.mjs';

const file = version => JSON.parse(readFileSync(new URL(`../dist/apps/docker-manager/${version}/manifest.json`, import.meta.url)));
test('Docker volume reference package preserves the pinned Engine', () => {
  const previous = file('29.10.1-compat1');
  const candidate = file('29.10.1-compat2');
  for (const field of ['compatibility','health','delivery','uninstall']) assert.deepEqual(candidate[field],previous[field]);
  assert.deepEqual(candidate.required_panel_features,[...previous.required_panel_features,'docker-volume-references-v1']);
  assert.deepEqual(validateManifest(candidate), []);
  assert.deepEqual(validateManifest(previous), []);
  for (const bad of [
    {...candidate,version:'29.10.1-compat2-preview'},
    {...candidate,required_panel_features:previous.required_panel_features},
    {...previous,required_panel_features:candidate.required_panel_features},
    {...candidate,delivery:{...candidate.delivery,target:'daily-report'}},
  ]) assert(validateManifest(bad).length);
});
