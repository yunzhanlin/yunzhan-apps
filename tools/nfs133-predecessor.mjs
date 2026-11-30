import {catalogBeforeFTP10, registryBeforeFTP10} from './ftp10-predecessor.mjs';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {createHash,verify} from 'node:crypto';
const base='registry/reviewed-catalogs/before-NFS133-candidate-20261130/', prefix='candidate/';
const sha=v=>createHash('sha256').update(v).digest('hex');
const read=n=>fs.readFileSync(new URL('../'+n,import.meta.url));
export function verifiedNFS133Predecessor(){
 const raw=read(base+prefix+'dist/catalog-v1.json'),pub=read(base+prefix+'signatures/catalog-v1.pub.pem'),sig=read(base+prefix+'signatures/catalog-v1.sig').toString().trim();
 assert.equal(sha(raw),'491bf2b21c1d3a46afacd35a53aee92c8b8e66142987d24564ee8ae904597e38');assert.equal(sha(pub),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');assert(verify(null,raw,pub,Buffer.from(sig,'base64')));
 const bundle=JSON.parse(read(base+prefix+'signatures/catalog-v1.bundle.json'));assert.equal(bundle.catalog,raw.toString());assert.equal(bundle.signature,sig);
 const catalog=JSON.parse(raw);assert.equal(catalog.apps.length,40);assert.equal(new Set(catalog.apps.map(x=>x.id)).size,40);
 const apps=catalog.apps.map(item=>{const raw=read(base+prefix+'dist/apps/'+item.id+'/'+item.version+'/manifest.json');assert.equal(sha(raw),item.sha256);const app=JSON.parse(raw);assert.equal(app.id,item.id);assert.equal(app.version,item.version);return app;});
 return {catalog,apps};
}
function exactNewManifest(){const raw=read('applications/nfs-manager/1.3.3/manifest.json');assert.equal(sha(raw),'2156720239b32e63a0dbbfec219cca33fd727f57183daca0b164c293f6e241c2');return {raw,app:JSON.parse(raw)};}
function checkHeader(current,old){assert.deepEqual(Object.keys(current).sort(),Object.keys(old).sort());for(const key of Object.keys(old))if(key!=='apps'&&key!=='generated_at')assert.deepEqual(current[key],old[key]);assert(Number.isFinite(Date.parse(current.generated_at))&&Date.parse(current.generated_at)>=Date.parse(old.generated_at));assert.deepEqual(current.apps.map(x=>x.id),old.apps.map(x=>x.id));assert.deepEqual(current.apps.filter(x=>x.id!=='nfs-manager'),old.apps.filter(x=>x.id!=='nfs-manager'));}
// Only the exact signed NFS133 successor is normalized for historical FTP/Disk
// tests. Any other changed package, header, ordering or timestamp is rejected.
export function catalogBeforeNFS133(current){
 current=catalogBeforeFTP10(current);
 const {catalog}=verifiedNFS133Predecessor();if(JSON.stringify(current)===JSON.stringify(catalog))return catalog;checkHeader(current,catalog);
 const {raw,app}=exactNewManifest();const {delivery,required_panel_features,compatibility,health,uninstall,schema_version,...meta}=app;
 const packageURL='https://raw.githubusercontent.com/yunzhanlin/yunzhan-apps/refs/heads/'+'codex/app-candidate'+'/'+prefix+'dist/apps/nfs-manager/1.3.3/manifest.json';
 assert.deepEqual(current.apps.find(x=>x.id==='nfs-manager'),{...meta,provider:delivery.provider,target:delivery.target,manage_route:delivery.manage_route,package_url:packageURL,sha256:sha(raw)});return catalog;
}
export function registryBeforeNFS133(current){
 current=registryBeforeFTP10(current);
 const raw=read(base+'registry/apps.json');assert.equal(sha(raw),'unused-on-candidate');const old=JSON.parse(raw);if(JSON.stringify(current)===JSON.stringify(old))return old;checkHeader(current,old);assert.deepEqual(current.apps.find(x=>x.id==='nfs-manager'),exactNewManifest().app);return old;
}
