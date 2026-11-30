import{candidateCatalogBeforeFTP9}from'../tools/ftp-candidate-predecessor.mjs';
import {historicalWebPredecessor} from '../tools/historical-web-predecessor.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {validateNewWebManifest} from '../tools/new-web-releases-contract.mjs';
import {validateManifest as historicalValidate} from '../tools/lib.mjs';
import {candidateSource} from '../tools/candidate-source.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
const read=name=>JSON.parse(fs.readFileSync(new URL('../'+name,import.meta.url)));
const oldCatalog=historicalWebPredecessor(root).catalog;
const oldRegistry=historicalWebPredecessor(root);
const current=candidateSource(read('registry/apps.json'),read('registry/candidate-apps.json'));

test('candidate publication preserves every other app and the original stable source',()=>{
  assert.equal(current.apps.length,40);
  const stable=execFileSync('git',['show','HEAD:registry/apps.json'],{cwd:root});
  assert(stable.equals(fs.readFileSync(new URL('../registry/apps.json',import.meta.url))));
  const catalog=candidateCatalogBeforeFTP9(read('registry/reviewed-catalogs/before-NFS134-candidate-20261130/dist/catalog-v1.json'));
  for(const old of oldCatalog.apps){
    const app=catalog.apps.find(app=>app.id===old.id);assert(app);
    if(['daily-report','redis'].includes(old.id))continue;
    assert.deepEqual(app,old);
    const manifest=read('candidate/dist/apps/'+app.id+'/'+app.version+'/manifest.json');
    assert.deepEqual(validateNewWebManifest(manifest),historicalValidate(manifest));
    assert.deepEqual(validateNewWebManifest(manifest),[]);
  }
  for(const old of oldRegistry.apps){
    assert.deepEqual(validateNewWebManifest(old),historicalValidate(old));
    assert.deepEqual(validateNewWebManifest(old),[]);
  }
});

test('new signed identities cannot borrow old handlers, another app, or incomplete feature declarations',()=>{
  for(const id of ['daily-report','redis']){
    const original=current.apps.find(app=>app.id===id);assert(original);
    assert.deepEqual(validateNewWebManifest(original),[]);
    const corruptions=[
      app=>delete app.required_panel_features,
      app=>app.required_panel_features=[],
      app=>app.required_panel_features=['unknown-handler'],
      app=>app.required_panel_features.push('unknown-handler'),
      app=>app.version='999.0.0',
      app=>app.id='another-app',
      app=>app.delivery.provider='docker',
      app=>app.delivery.target='other-target',
      app=>app.delivery.manage_route='terminal',
      app=>app.unreviewed_field=true,
      app=>app.version=id==='daily-report'?'1.4.1':'8.2.11-compat1',
    ];
    if(id==='daily-report')corruptions.push(app=>app.required_panel_features.reverse(),app=>app.required_panel_features.pop());
    for(const mutate of corruptions){const app=structuredClone(original);mutate(app);assert(validateNewWebManifest(app).length>0,JSON.stringify(app));}
  }
  const alias=structuredClone(current.apps.find(app=>app.id==='redis'));
  alias.id='other-app';delete alias.required_panel_features;
  assert(validateNewWebManifest(alias).length>0,'foreign identity may not borrow the exact Redis runtime target');
});
