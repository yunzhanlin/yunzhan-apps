import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validateManifest} from '../tools/lib.mjs';

const manifest = version => JSON.parse(readFileSync(new URL(`../dist/apps/file-monitor/${version}/manifest.json`, import.meta.url)));

test('file monitor snapshot release retains the existing policy and safe uninstall capabilities', () => {
  const old = manifest('1.4.2');
  const next = manifest('1.4.3');
  assert.deepEqual(next.required_panel_features, [...old.required_panel_features, 'file-monitor-event-snapshot-v1']);
  for (const field of ['compatibility', 'delivery', 'health', 'uninstall']) assert.deepEqual(next[field], old[field]);
  assert.deepEqual(validateManifest(old), []);
  assert.deepEqual(validateManifest(next), []);
  for (const wrong of [
    {...next, version:'1.4.3-preview'},
    {...next, version:'1.4.2'},
    {...next, required_panel_features:old.required_panel_features},
    {...next, id:'site-diagnosis'},
    {...next, health:{...next.health,target:'/api/app-modules/site-diagnosis'}},
  ]) assert(validateManifest(wrong).length);
});

test('file monitor policy pagination explicitly requires the matching panel handler', () => {
  const previous = manifest('1.4.3');
  const next = JSON.parse(readFileSync(new URL('../applications/file-monitor/1.4.4/manifest.json', import.meta.url)));
  assert.deepEqual(next.required_panel_features, [...previous.required_panel_features, 'file-monitor-policy-pagination-v1']);
  for (const field of ['compatibility', 'delivery', 'health', 'uninstall']) assert.deepEqual(next[field], previous[field]);
  assert.deepEqual(validateManifest(previous), []);
  assert.deepEqual(validateManifest(next), []);
  for (const invalid of [
    {...previous, required_panel_features:next.required_panel_features},
    {...next, required_panel_features:previous.required_panel_features},
    {...next, version:'1.4.4-preview'},
    {...next, id:'site-diagnosis'},
  ]) assert(validateManifest(invalid).length);
});
