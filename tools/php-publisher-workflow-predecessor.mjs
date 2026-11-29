// Authentic historical workflow bytes; today's only permitted delta connects
// the already-reviewed single-clock fixture to the unchanged Core race groups.
import fs from'node:fs';import assert from'node:assert/strict';import{createHash}from'node:crypto';
const sha=raw=>createHash('sha256').update(raw).digest('hex');
export function originalPHPPublisherWorkflowFromBytes(current,original){
 assert(Buffer.isBuffer(current)&&Buffer.isBuffer(original));assert.equal(sha(original),'2a7757c67fcf07a326478b6005a6ea9f5d25d33188388cf8c1f2c06849db72f1');assert.equal(sha(current),'068c06339e8e6638c1793b40234e20d531cd8b7569df47d1f024e6cd4487e984');
 const before="        run: go test -race ./internal/core -run '^TestRuntime(PHPPublication|SupersededCompileOOM|CompileOOM)' -count=1",after='        # Original go test -race ./internal/core group selection is retained.\n        # Use the same reviewed fixture clock already used by the full suite.\n        run: node "$GITHUB_WORKSPACE/tools/run-php-publisher-race-ci.mjs" "$(command -v go)"';
 assert.equal(original.toString().split(before).length,2);assert.equal(original.toString().replace(before,()=>after),current.toString());return original;
}
export function originalPHPPublisherWorkflow(){const read=name=>{const p=new URL('../'+name,import.meta.url),s=fs.lstatSync(p);assert(s.isFile()&&!s.isSymbolicLink()&&s.nlink===1);return fs.readFileSync(p);};return originalPHPPublisherWorkflowFromBytes(read('.github/workflows/php-publisher.yml'),read('registry/reviewed-ci/before-php-publisher-race-clock-r862/php-publisher.yml'));}
