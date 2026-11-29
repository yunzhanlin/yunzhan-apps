import fs from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import assert from 'node:assert/strict';
export const diskPredecessorRoot='registry/reviewed-catalogs/before-disk141-20261129/';
// Exact signed Task132 commit a6e2c4ed, before Disk141. Publication depends on
// PR90 merging unchanged; original assertions retain their authentic input.
export function verifiedDiskPredecessor(){
 const read=n=>fs.readFileSync(new URL('../'+diskPredecessorRoot+n,import.meta.url));
 const sha=b=>createHash('sha256').update(b).digest('hex');
 const raw=read('dist/catalog-v1.json'),key=read('signatures/catalog-v1.pub.pem');
 assert.equal(sha(raw),'543fd1464491a787040843083fad2684302f51a8147a75e0cd278bc0400b31a4');assert.equal(sha(key),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
 const sig=read('signatures/catalog-v1.sig').toString().trim();assert(verify(null,raw,createPublicKey(key),Buffer.from(sig,'base64')));
 const bundle=JSON.parse(read('signatures/catalog-v1.bundle.json'));assert.equal(bundle.catalog,raw.toString());assert.equal(bundle.signature,sig);
 const catalog=JSON.parse(raw),registry=JSON.parse(read('registry/apps.json'));assert.equal(catalog.apps.length,40);assert.equal(registry.apps.length,40);assert.equal(new Set(catalog.apps.map(a=>a.id)).size,40);
 for(const app of registry.apps){const entry=catalog.apps.find(a=>a.id===app.id);assert(entry);assert.equal(entry.version,app.version);const raw=read('dist/apps/'+app.id+'/'+app.version+'/manifest.json');assert.equal(raw.toString(),JSON.stringify(app,null,2)+'\n');assert.equal(sha(raw),entry.sha256);}
 assert.equal(registry.apps.find(a=>a.id==='disk-analysis').version,'1.4.0');return {catalog,registry};
}
