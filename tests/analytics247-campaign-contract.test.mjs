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
