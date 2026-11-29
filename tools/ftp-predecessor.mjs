import {registryBeforeNFS133} from './nfs133-predecessor.mjs';
import fs from 'node:fs';import assert from 'node:assert/strict';import{createHash,createPublicKey,verify}from'node:crypto';
export const ftpPredecessorRoot='registry/reviewed-catalogs/before-FTP9-20261130/';
const sha=raw=>createHash('sha256').update(raw).digest('hex');
export function verifiedFTPPredecessor(){
 const read=name=>fs.readFileSync(new URL('../'+ftpPredecessorRoot+name,import.meta.url));
 const raw=read('dist/catalog-v1.json'),pub=read('signatures/catalog-v1.pub.pem'),signature=read('signatures/catalog-v1.sig').toString().trim();
 assert.equal(sha(raw),'3ee4e039e100a043734fcdfaf69b006d6a7e2a7d9b92c2c45a17b4f949265825');assert.equal(sha(pub),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');assert(verify(null,raw,createPublicKey(pub),Buffer.from(signature,'base64')));
 const bundle=JSON.parse(read('signatures/catalog-v1.bundle.json'));assert.equal(bundle.catalog,raw.toString());assert.equal(bundle.signature,signature);
 const catalog=JSON.parse(raw),registry=JSON.parse(read('registry/apps.json'));assert.equal(catalog.apps.length,40);assert.equal(registry.apps.length,40);assert.equal(new Set(registry.apps.map(a=>a.id)).size,40);
 for(const app of registry.apps){const entry=catalog.apps.find(a=>a.id===app.id);assert(entry);const bytes=read('dist/apps/'+app.id+'/'+app.version+'/manifest.json');assert.equal(bytes.toString(),JSON.stringify(app,null,2)+'\n');assert.equal(sha(bytes),entry.sha256);assert.equal(entry.version,app.version);}
 assert.equal(registry.apps.find(a=>a.id==='pure-ftpd').version,'1.0.54-compat6');assert.equal(registry.apps.find(a=>a.id==='disk-analysis').version,'1.4.1');return{catalog,registry};
}
// An exact subsequent FTP-only publication restores the authentic Disk141
// boundary for its unchanged other39 assertion. No other edit is normalized.
export function registryBeforeFTP9(current){
 current=registryBeforeNFS133(current);
 const {registry}=verifiedFTPPredecessor();
 if(JSON.stringify(current)===JSON.stringify(registry))return registry;
 assert.deepEqual(Object.keys(current).sort(),Object.keys(registry).sort());assert.equal(current.schema_version,registry.schema_version);assert.equal(current.repository,registry.repository);assert(Number.isFinite(Date.parse(current.generated_at))&&Date.parse(current.generated_at)>=Date.parse(registry.generated_at));assert.equal(current.apps.length,40);
 assert.deepEqual(current.apps.filter(a=>a.id!=='pure-ftpd'),registry.apps.filter(a=>a.id!=='pure-ftpd'));
 const found=current.apps.filter(a=>a.id==='pure-ftpd');assert.equal(found.length,1);const raw=fs.readFileSync(new URL('../dist/apps/pure-ftpd/1.0.54-compat9/manifest.json',import.meta.url));assert.equal(sha(raw),'a5a2e82912b41c6076115b61a33327612e92b60ec0fe6e658cc9c65afc445a08');assert.deepEqual(found[0],JSON.parse(raw));return registry;
}
