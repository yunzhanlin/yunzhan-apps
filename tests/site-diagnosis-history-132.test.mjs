import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validatePublishedManifest } from '../tools/build.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const old = read('../dist/apps/site-diagnosis/1.3.1/manifest.json');
const current = read('../dist/apps/site-diagnosis/1.3.2/manifest.json');

test('site diagnosis history binds its exact signed version without displacing the Apache handler', () => {
  assert.equal(current.version,'1.3.2');
  assert.deepEqual(current.required_panel_features,[...old.required_panel_features,'site-diagnosis-history-v1']);
  assert.deepEqual(validatePublishedManifest(current),[]);
  assert.deepEqual(validatePublishedManifest(old),[]);
  for (const changed of [
    { ...current, required_panel_features: old.required_panel_features },
    { ...old, required_panel_features: current.required_panel_features },
    { ...current, id:'other-app', delivery:{...current.delivery,target:'other-app'} },
    { ...current, version:'1.3.2-compat1' },
  ]) assert(validatePublishedManifest(changed).length>0);
});

test('HTTPS redirect checks bind to the current website diagnosis manifest', () => {
  const next = read('../registry/apps.json').apps.find(app => app.id === 'site-diagnosis');
  assert.equal(next.version, '1.3.3');
  assert.deepEqual(next.required_panel_features, [...current.required_panel_features, 'site-diagnosis-https-redirect-v1']);
  assert.deepEqual(validatePublishedManifest(next), []);
  for (const changed of [
    { ...next, required_panel_features: current.required_panel_features },
    { ...current, required_panel_features: next.required_panel_features },
    { ...next, id: 'other-app', delivery: { ...next.delivery, target: 'other-app' } },
  ]) assert(validatePublishedManifest(changed).length > 0);
});
