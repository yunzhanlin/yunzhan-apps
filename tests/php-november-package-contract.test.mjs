import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validatePublishedManifest} from '../tools/build.mjs';

const previous = JSON.parse(readFileSync(new URL('../registry/apps.json', import.meta.url))).apps;
const branches = {'php-82':'8.2.36','php-83':'8.3.37','php-84':'8.4.28','php-85':'8.5.13'};
const feature = 'php-security-20261119-v1';

test('the 40 existing published manifests keep their original distribution contract', () => {
  assert.equal(previous.length, 40);
  for (const app of previous) assert.deepEqual(validatePublishedManifest(app), [], app.id);
});

test('only exact November PHP branches can request the new programme handler', () => {
  for (const [id, version] of Object.entries(branches)) {
    const manifest = {
      ...previous.find(app => app.id === id),
      version: version + '-compat1',
      delivery: {provider: 'runtime', target: 'php-' + version, manage_route: 'runtimes'},
      required_panel_features: [feature],
    };
    assert.deepEqual(validatePublishedManifest(manifest), []);
    for (const changes of [
      {version: version + '-compat2'},
      {id: 'php-81'},
      {required_panel_features: []},
      {required_panel_features: ['php-security-20261021-v1']},
      {delivery: {...manifest.delivery, target: 'php-8.4.27'}},
      {delivery: {...manifest.delivery, manage_route: 'sites'}},
    ]) {
      assert.notEqual(validatePublishedManifest({...manifest, ...changes}).length, 0);
    }
  }
});
