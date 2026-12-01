import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import{createHash,createPublicKey,verify}from'node:crypto';
const read=n=>fs.readFileSync(new URL('../'+n,import.meta.url),'utf8'),old=n=>read('tests/fixtures/before-php8-retirement/'+n),publication='registry/reviewed-catalogs/before-load-balance-stream-20261027';
test('historical CI selects only the authentic signed50 input and retains every workflow command',()=>{
 const original=old('.github/workflows/verify.yml'),previous='-published-app-registry-root "$GITHUB_WORKSPACE"';assert.equal(original.split(previous).length,2);assert.equal(read('.github/workflows/verify.yml'),original.replace(previous,'-published-app-registry-root "$GITHUB_WORKSPACE/'+publication+'"'));
 const text=read(publication+'/dist/catalog-v1.json'),key=read(publication+'/signatures/catalog-v1.pub.pem'),signature=read(publication+'/signatures/catalog-v1.sig').trim();assert.equal(createHash('sha256').update(text).digest('hex'),'247c8db6cc762413c0779f8cb8a251b16d01b641b109981f084076c20f104813');assert.equal(JSON.parse(text).apps.length,50);assert(verify(null,Buffer.from(text),createPublicKey(key),Buffer.from(signature,'base64')));
 for(const app of JSON.parse(text).apps)assert.equal(createHash('sha256').update(read(publication+'/dist/apps/'+app.id+'/'+app.version+'/manifest.json')).digest('hex'),app.sha256);
});
test('the old single Memcached refusal and all49 positive siblings are not weakened',()=>{
 const original=old('tools/verify-memcached-retirement-handler-boundary.mjs');const expected=original.replace('read=n=>fs.readFileSync(root+n)',"publication=root+'"+publication+"/',read=n=>fs.readFileSync(publication+n)").replace("'-published-app-registry-root',root]","'-published-app-registry-root',publication]").replace("sources();const raw=read('dist/catalog-v1.json')","sources();assert.equal(sha(read('dist/catalog-v1.json')),'247c8db6cc762413c0779f8cb8a251b16d01b641b109981f084076c20f104813');const raw=read('dist/catalog-v1.json')");assert.equal(read('tools/verify-memcached-retirement-handler-boundary.mjs'),expected);
});
test('all original IDS consumer rule counts signatures and expiry assertions remain exact after moving the historical catalogue',()=>{
 const original=old('tests/ids-data-verifier/ruledata_test.go');
 const digest='247c8db6cc762413c0779f8cb8a251b16d01b641b109981f084076c20f104813';
 const previous='publishedEnvelopeFrom(t, "signatures/catalog-v1.bundle.json", "'+digest+'")';
 const originalData='data, dataSig := decode(read(prefix + "catalog-v1.bundle.json"))';
 assert.equal(original.split(previous).length,2);
 assert.equal(original.split(originalData).length,2);
 const expected=original.replace(previous,'publishedEnvelopeFrom(t, "'+publication+'/signatures/catalog-v1.bundle.json", "'+digest+'")')
   .replace(originalData,'data, dataSig := decode(read(prefix + "history/sequence-1/catalog-v1.bundle.json"))');
 assert.equal(read('tests/ids-data-verifier/ruledata_test.go'),expected);
});
test('historical40 keeps its immutable SDK alongside a separate authenticated current40 gate',()=>{
 const workflow=read('.github/workflows/active40-abi.yml'),tool=read('tools/run-active40-abi-ci.mjs'),observer=read('tests/active40-consumer-observer.go');assert(workflow.includes('actual-current40-published-abi:')&&workflow.includes('run-published40-abi-ci.py')&&workflow.includes('--historical-before-redis-aof'));for(const text of['ubuntu-24.04, ubuntu-24.04-arm','d1266b12fbd2941f908ffcdc4bea1383da3e2254','run-active40-abi-ci.mjs','memcached-retirement-handler-models-amd64:','fetch-depth: 0','run-memcached-retirement-handler-models-ci.mjs','go test -race ./... -count=1'])assert(workflow.includes(text),text);assert(!/continue-on-error|TestNone|--overlay|reset-failed/.test(workflow));for(const text of['0cc9bcf71499f1e303a60d0a52091db05f7c245e437033812b3e783ce5210d1d','2639','production_source_overlays:0','tests:41','verifySDK(sdk)'])assert(tool.includes(text),text);assert(observer.includes('len(catalog.Apps)!=40'));assert(!observer.includes('t.Skip'));
});
