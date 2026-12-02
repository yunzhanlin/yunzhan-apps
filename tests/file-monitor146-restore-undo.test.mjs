import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validateManifest } from '../tools/lib.mjs';

const file = version => JSON.parse(readFileSync(new URL(`../dist/apps/file-monitor/${version}/manifest.json`, import.meta.url)));
test('signed restore-undo package preserves every previous monitor feature', () => {
  const previous = file('1.4.5');
  const candidate = file('1.4.6');
  for (const field of ['compatibility','health','delivery','uninstall']) assert.deepEqual(candidate[field],previous[field]);
  assert.deepEqual(candidate.required_panel_features,[...previous.required_panel_features,'file-monitor-restore-undo-v1']);
  assert.deepEqual(validateManifest(candidate), []);
  assert.deepEqual(validateManifest(previous), []);
  for (const bad of [
    {...candidate,version:'1.4.6-preview'},
    {...candidate,required_panel_features:previous.required_panel_features},
    {...previous,required_panel_features:candidate.required_panel_features},
    {...candidate,delivery:{...candidate.delivery,target:'daily-report'}},
  ]) assert(validateManifest(bad).length);
});
