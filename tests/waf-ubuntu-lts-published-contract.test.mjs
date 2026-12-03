import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {validatePublishedManifest} from '../tools/build.mjs';

const read=(name)=>readFileSync(new URL('../'+name,import.meta.url));
const sha=(data)=>createHash('sha256').update(data).digest('hex');

test('official WAF 2.6.2 binds its package and Linux release without modifying the older scope',()=>{
  const old=JSON.parse(read('dist/apps/nginx-waf/2.6.1/manifest.json'));
  const raw=read('dist/apps/nginx-waf/2.6.2/manifest.json');
  const current=JSON.parse(raw);
  const release=JSON.parse(read('applications/nginx-waf/2.6.2/release.json'));
  assert.deepEqual(validatePublishedManifest(old),[]);
  assert.deepEqual(validatePublishedManifest(current),[]);
  assert.deepEqual(current.compatibility.os,['debian-12','debian-13','ubuntu-22.04','ubuntu-24.04','ubuntu-26.04']);
  assert.deepEqual(current.compatibility.architectures,['amd64','arm64']);
  assert.deepEqual(current.country_data_channel,old.country_data_channel);
  assert(validatePublishedManifest({...old, compatibility:current.compatibility}).length);
  assert(validatePublishedManifest({...current, required_panel_features:old.required_panel_features}).length);
  assert.equal(release.manifest_sha256,sha(raw));
  assert.deepEqual(Object.keys(release.programme_archives).sort(),['amd64','arm64']);
  assert.equal(release.official_programme_publisher_key_sha256,sha(read('applications/nginx-waf/2.6.2/panel-release-signing.pub')));
});
