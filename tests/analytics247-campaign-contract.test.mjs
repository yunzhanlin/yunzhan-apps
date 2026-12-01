import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validatePublishedManifest } from '../tools/build.mjs';
import { analyticsCampaignFeature } from '../tools/analytics-campaign-contract.mjs';

const read = path => JSON.parse(readFileSync(new URL('../'+path, import.meta.url)));
const prior = read('dist/apps/website-analytics/2.4.6/manifest.json');
const current = read('applications/website-analytics/2.4.7/manifest.json');

test('signed campaign attribution binds only the new Website Analytics release', () => {
  assert.deepEqual(validatePublishedManifest(prior), []);
  assert.deepEqual(validatePublishedManifest(current), []);
  assert.deepEqual(current.required_panel_features, [...prior.required_panel_features, analyticsCampaignFeature]);
  for (const changed of [
    {...current, required_panel_features: undefined},
    {...current, required_panel_features: prior.required_panel_features},
    {...current, version: '2.4.7-compat1'},
    {...current, delivery: {...current.delivery, manage_route: 'sites'}},
    {...current, id: 'site-diagnosis'},
    {...prior, required_panel_features: current.required_panel_features},
  ]) assert.notEqual(validatePublishedManifest(changed).length, 0);
});

test('the collection exclusion package preserves its predecessor and exact rule handler', () => {
  const candidate = read('applications/website-analytics/2.4.8/manifest.json');
  const feature = 'website-analytics-collection-exclusions-v1';
  assert.deepEqual(validatePublishedManifest(current), []);
  assert.deepEqual(validatePublishedManifest(candidate), []);
  assert.deepEqual(candidate.required_panel_features, [...current.required_panel_features, feature]);
  for (const changed of [
    {...candidate, required_panel_features: current.required_panel_features},
    {...candidate, version: '2.4.8+build'},
    {...candidate, delivery: {...candidate.delivery, target: 'website-statistics-v2'}},
    {...current, required_panel_features: candidate.required_panel_features},
  ]) assert.notEqual(validatePublishedManifest(changed).length, 0);
});

test('signed advertising binds the five UTM fields and landing lookup to the exact release', () => {
  const original = read('applications/website-analytics/2.4.8/manifest.json');
  const candidate = read('applications/website-analytics/2.4.9/manifest.json');
  assert.deepEqual(validatePublishedManifest(original), []);
  assert.deepEqual(validatePublishedManifest(candidate), []);
  assert.deepEqual(candidate.required_panel_features, [...original.required_panel_features, 'website-analytics-advertising-v1']);
  for (const altered of [
    {...candidate, version: '2.4.9-compat1'},
    {...candidate, required_panel_features: original.required_panel_features},
    {...original, required_panel_features: candidate.required_panel_features},
  ]) assert.notEqual(validatePublishedManifest(altered).length, 0);
});

test('saved funnels require the exact release and retain every inherited feature', () => {
  const previous = read('applications/website-analytics/2.4.9/manifest.json');
  const candidate = read('applications/website-analytics/2.4.10/manifest.json');
  assert.deepEqual(validatePublishedManifest(previous), []);
  assert.deepEqual(validatePublishedManifest(candidate), []);
  assert.deepEqual(candidate.required_panel_features, [...previous.required_panel_features, 'website-analytics-saved-funnels-v1']);
  for (const altered of [
    {...candidate, version: '2.4.10+build'},
    {...candidate, required_panel_features: previous.required_panel_features},
    {...candidate, required_panel_features: candidate.required_panel_features.slice(1)},
    {...previous, required_panel_features: candidate.required_panel_features},
  ]) assert.notEqual(validatePublishedManifest(altered).length, 0);
});
