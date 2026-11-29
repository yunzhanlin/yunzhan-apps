import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';
test('published SDK extraction verifies exact files and refuses archive/source/link/origin tampering',()=>{
 const result=spawnSync('python3',['-B','-m','unittest','discover','-s','tests','-p','test_published40_source.py','-v'],{cwd:fileURLToPath(new URL('../',import.meta.url)),encoding:'utf8',timeout:30000});
 assert.equal(result.status,0,result.stdout+result.stderr);assert.match(result.stderr,/Ran 5 tests/);assert(!/skipped=/u.test(result.stderr));
});
test('old SDK remains historical and the complete signed current SDK is mandatory on both architectures',()=>{
 const text=fs.readFileSync(new URL('../.github/workflows/active40-abi.yml',import.meta.url),'utf8');
 for(const part of ['historical-before-redis-aof-abi:','--historical-before-redis-aof','actual-current40-published-abi:','run-published40-abi-ci.py'])assert(text.includes(part));
 assert.equal(text.split('os: [ubuntu-24.04, ubuntu-24.04-arm]').length,3);assert(!text.includes('continue-on-error'));
});
