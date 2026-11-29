import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

const witness='5f8457971e3ca4868d85c70d3f854d5773f25c8f';
export function ensureOriginalMobileWitness(root) {
  const args=['cat-file','-e',witness+'^{commit}'];
  const present=()=>spawnSync('git',args,{cwd:root,stdio:'ignore',timeout:15000}).status===0;
  if(present())return;
  assert(process.env.GITHUB_ACTIONS==='true' && process.env.GITHUB_REPOSITORY==='yunzhanlin/yunzhan-apps','Fetch the fixed original mobile witness before running the historical Git assertions');
  const remote=spawnSync('git',['remote','get-url','origin'],{cwd:root,encoding:'utf8',timeout:15000});
  assert.equal(remote.status,0);
  const url=new URL(remote.stdout.trim());
  assert.equal(url.protocol,'https:');assert.equal(url.hostname,'github.com');
  assert(['/yunzhanlin/yunzhan-apps','/yunzhanlin/yunzhan-apps.git'].includes(url.pathname));
  // A shallow checkout lacks this authentic old commit. Fetch exactly this
  // read-only object; keep every original tree, catalogue and client assertion.
  console.log(JSON.stringify({fetch_original_mobile_witness:witness,source_or_tests_rewritten:false}));
  const result=spawnSync('git',['fetch','--no-tags','--depth=1','origin',witness],{cwd:root,stdio:'pipe',timeout:120000});
  assert.equal(result.status,0,'Original immutable Git witness could not be fetched');
  assert(present(),'Original Git witness remains unavailable');
}
