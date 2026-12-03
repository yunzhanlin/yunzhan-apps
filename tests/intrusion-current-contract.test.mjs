import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {validatePublishedManifest} from '../tools/build.mjs';
import {sha256} from '../tools/lib.mjs';

const read = path => readFileSync(new URL(path, import.meta.url));
const qualified = read('../dist/apps/anti-intrusion/1.1.2/manifest.json');
const manifest = JSON.parse(qualified);
const currentBytes = read('../dist/apps/anti-intrusion/1.1.3/manifest.json');
const current = JSON.parse(currentBytes);
const predecessor = JSON.parse(read('../dist/apps/anti-intrusion/1.1.0/manifest.json'));

test('active Intrusion uses the qualified 1.1.3 manifest and preserves its predecessors', () => {
  assert.equal(sha256(qualified), 'dd15a4efbe4fb8b6e0eff259a7b97a002aeaa14d2d34d3ecb930afa10ab5a0a9');
  const active = JSON.parse(read('../registry/apps.json')).apps;
  assert.equal(active.length, 40);
  assert.equal(sha256(currentBytes), '9638d3bdb022e4f58e978b229f64c6ab35c761e45253df3b1fb5086a66d29d7a');
  assert.deepEqual(active.find(item => item.id === manifest.id), current);
  assert.deepEqual(validatePublishedManifest(current), []);
  assert.deepEqual(validatePublishedManifest(manifest), []);
  assert.deepEqual(validatePublishedManifest(predecessor), []);
});

test('current Intrusion rejects aliased releases and incompatible or incomplete panel delivery', () => {
  const changes = [
    app => { delete app.required_panel_features; },
    app => app.required_panel_features.pop(),
    app => app.required_panel_features.reverse(),
    app => app.required_panel_features.push('intrusion-debian12-v1'),
    app => app.compatibility.os.push('debian-11'),
    app => app.compatibility.architectures.pop(),
    app => app.id = 'system-hardening',
    app => app.version = '1.1.2-compat1',
    app => app.version = '1.1.3',
    app => app.stage = 'design',
    app => app.delivery.manage_route = 'app-modules',
    app => app.delivery.image = 'example.com/unreviewed',
    app => app.health.target = '/api/other',
    app => app.uninstall.preserve_data = false,
    app => app.extra = true,
  ];
  for (const change of changes) {
    const input = structuredClone(manifest);
    change(input);
    assert.notEqual(validatePublishedManifest(input).length, 0, change.toString());
  }
  const schema = JSON.parse(read('../schema/current-app.schema.json'));
  const ref = '#/$defs/intrusionDebian12112';
  assert(schema.allOf[0].then.oneOf.some(rule => rule.$ref === ref));
  assert(schema.allOf.some(rule => rule.then?.$ref === ref));
  const properties = schema.$defs.intrusionDebian12112.properties;
  assert.deepEqual(properties.compatibility.const, manifest.compatibility);
  assert.deepEqual(properties.required_panel_features.const, manifest.required_panel_features);
});

test('Intrusion 1.1.3 binds its exact Ubuntu 26 platform, Linux architecture and complete ordered handlers', () => {
  const mutated = [
    {...current, compatibility: manifest.compatibility},
    {...current, required_panel_features: manifest.required_panel_features},
    {...current, id: 'system-hardening'},
    {...current, version: '1.1.3-compat1'},
  ];
  for (const invalid of mutated) assert(validatePublishedManifest(invalid).length);
  const schema = JSON.parse(read('../schema/current-app.schema.json'));
  const ref = '#/$defs/intrusionUbuntu26113';
  assert(schema.allOf[0].then.oneOf.some(rule => rule.$ref === ref));
  assert(schema.allOf.some(rule => rule.then?.$ref === ref));
  const properties = schema.$defs.intrusionUbuntu26113.properties;
  assert.deepEqual(properties.compatibility.const, current.compatibility);
  assert.deepEqual(properties.required_panel_features.const, current.required_panel_features);
});
