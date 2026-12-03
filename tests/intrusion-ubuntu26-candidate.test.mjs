import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {validateManifest} from '../tools/lib.mjs';

const manifest=(version)=>JSON.parse(readFileSync(new URL('../candidate/dist/apps/anti-intrusion/'+version+'/manifest.json',import.meta.url)));

test('the Ubuntu 26.04 signed release preserves the original scope of the 1.1.2 package',()=>{
  const previous=manifest('1.1.2');
  const current=manifest('1.1.3');
  assert.deepEqual(validateManifest(previous),[]);
  assert.deepEqual(validateManifest(current),[]);
  assert.deepEqual(current.compatibility.os,[...previous.compatibility.os,'ubuntu-26.04']);
  assert.deepEqual(current.compatibility.architectures,['amd64','arm64']);
  assert.deepEqual(current.required_panel_features,[...previous.required_panel_features,'intrusion-ubuntu26-v1']);
  assert(validateManifest({...current,required_panel_features:previous.required_panel_features}).length);
  assert(validateManifest({...previous,compatibility:current.compatibility}).length);
  assert(validateManifest({...current,version:'1.1.4'}).length);
});
