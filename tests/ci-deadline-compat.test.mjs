import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {priorHTTPSRunnerDeadline,priorHTTPSRunnerSHA,boundedHTTPSRunnerSHA} from '../tools/ci-deadline-compat.mjs';
const raw=fs.readFileSync(new URL('../tools/run-https-fixture-ci.mjs',import.meta.url));
const sha=b=>createHash('sha256').update(b).digest('hex');
test('bounded full-suite deadline changes exactly one invocation and preserves all historical bytes',()=>{
 assert.equal(sha(raw),boundedHTTPSRunnerSHA);const restored=priorHTTPSRunnerDeadline(raw);
 assert.equal(sha(restored),priorHTTPSRunnerSHA);assert.equal(priorHTTPSRunnerDeadline(restored),restored);
 assert(raw.includes("...args.slice(1),'-timeout=20m'"));assert(restored.includes('...args.slice(1)]'));
});
test('unknown test filters, deadlines, scope and assertion changes never normalize to historical proof',()=>{
 for(const text of [raw+'\n',raw.toString().replace('-timeout=20m','-timeout=0'),raw.toString().replace('-timeout=20m','-timeout=30m'),raw.toString().replace('args.slice(1)',"['./internal/executor']"),raw.toString().replace('assert.equal(result.status,0)','assert(true)'),raw.toString().replace("process.env.GITHUB_ACTIONS==='true'",'true')])assert.throws(()=>priorHTTPSRunnerDeadline(Buffer.from(text)));
 assert.throws(()=>priorHTTPSRunnerDeadline(raw.toString()));
});
