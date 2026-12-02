import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {analyticsCampaignErrors, analyticsDashboardFeature} from '../tools/analytics-campaign-contract.mjs';

function release(version) {
  return JSON.parse(readFileSync(new URL(`../dist/apps/website-analytics/${version}/manifest.json`, import.meta.url)));
}

test('2.4.11 requires the verified dashboard and every preceding handler', () => {
  const previous = release('2.4.10');
  const current = release('2.4.11');
  assert.deepEqual(current.required_panel_features, [...previous.required_panel_features, analyticsDashboardFeature]);
  assert.deepEqual(current.delivery, previous.delivery);
  assert.deepEqual(current.compatibility, previous.compatibility);
  assert.deepEqual(current.uninstall, previous.uninstall);
  assert.deepEqual(analyticsCampaignErrors(current), []);
  assert.deepEqual(analyticsCampaignErrors(previous), []);

  for (const manifest of [
    {...current, version: '2.4.11+build'},
    {...current, required_panel_features: previous.required_panel_features},
    {...current, id: 'website-statistics-v2'},
    {...current, delivery: {...current.delivery, manage_route: 'sites'}},
  ]) {
    assert(analyticsCampaignErrors(manifest)?.length);
  }
});
