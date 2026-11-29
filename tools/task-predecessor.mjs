import fs from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import assert from 'node:assert/strict';
export const taskPredecessorRoot='registry/reviewed-catalogs/before-task132-20261129/';
// Exact published main8c45f291, before Task132. Retained tests consume these
// authentic original identities; separate tests exercise the current manifest.
export function verifiedTaskPredecessor(){
 const read=n=>fs.readFileSync(new URL('../'+taskPredecessorRoot+n,import.meta.url));
 const sha=b=>createHash('sha256').update(b).digest('hex');
 const raw=read('dist/catalog-v1.json'),key=read('signatures/catalog-v1.pub.pem');
 assert.equal(sha(raw),'ecc22e70658a3f9377a89e0570e35c21d67f2391121bb814e243efdcb1258fee');assert.equal(sha(key),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
 const sig=read('signatures/catalog-v1.sig').toString().trim();assert(verify(null,raw,createPublicKey(key),Buffer.from(sig,'base64')));
 const bundle=JSON.parse(read('signatures/catalog-v1.bundle.json'));assert.equal(bundle.catalog,raw.toString());assert.equal(bundle.signature,sig);
 const catalog=JSON.parse(raw),registry=JSON.parse(read('registry/apps.json'));assert.equal(catalog.apps.length,40);assert.equal(registry.apps.length,40);assert.equal(new Set(catalog.apps.map(a=>a.id)).size,40);
 for(const app of registry.apps){const entry=catalog.apps.find(a=>a.id===app.id);assert(entry);assert.equal(entry.version,app.version);const raw=read('dist/apps/'+app.id+'/'+app.version+'/manifest.json');assert.equal(raw.toString(),JSON.stringify(app,null,2)+'\n');assert.equal(sha(raw),entry.sha256);}
 assert.equal(registry.apps.find(a=>a.id==='task-manager').version,'1.2.1');return {catalog,registry};
}
