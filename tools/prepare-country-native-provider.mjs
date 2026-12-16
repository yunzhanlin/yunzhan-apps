// Public test data only, verified against the original published authority.
// No private key, panel credential, app installation or WAF activation.
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import assert from 'node:assert/strict';import {createHash,createPublicKey,verify} from 'node:crypto';import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('..',import.meta.url)),sha=x=>createHash('sha256').update(x).digest('hex');
export async function prepareCountryProvider(){
 const data='data/geodata/dbip-city-lite-v1/releases/2026-10-072848fd40e0a17eaf4fb95ba7f7370e9dcde9b2841ac58412ac11512461e1e7/',pub=fs.readFileSync(root+'signatures/catalog-v1.pub.pem'),manifest=fs.readFileSync(root+data+'manifest.json'),sig=fs.readFileSync(root+data+'manifest.json.sig');
 assert.equal(sha(pub),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');assert.equal(sha(manifest),'072848fd40e0a17eaf4fb95ba7f7370e9dcde9b2841ac58412ac11512461e1e7');const m=JSON.parse(manifest);assert.equal(m.source,'https://download.db-ip.com/free/dbip-city-lite-2026-10.mmdb.gz');assert.equal(m.compressed_bytes,60193321);assert.equal(m.compressed_sha256,'c839d407f85a1e0bddba354cef16b2c398182d1c34ed8d985555dce134b36b14');assert(verify(null,Buffer.concat([Buffer.from('yunzhan-geodata-city-v1\n'),manifest]),createPublicKey(pub),Buffer.from(sig.toString().trim(),'base64')));
 const request=url=>fetch(url,{redirect:'error',signal:AbortSignal.timeout(120000)});
 let response=await request(m.source);
 // Only an expired download URL may use the fixed archive. The signed
 // manifest, byte limit and SHA-256 below apply to both responses.
 if(response.status===404 || response.status===410){
  await response.body?.cancel();
  response=await request('https://dbip.mirror.framasoft.org/files/dbip-city-lite-2026-10.mmdb.gz');
 }
 assert.equal(response.status,200);if(response.headers.get('content-length')!==null)assert.equal(Number(response.headers.get('content-length')),m.compressed_bytes);
 const parts=[];let total=0;assert(response.body);for await(const block of response.body){total+=block.length;if(total>m.compressed_bytes){await response.body.cancel().catch(()=>{});throw Error('Published compressed byte limit exceeded')}parts.push(block);}assert.equal(total,m.compressed_bytes);const compressed=Buffer.concat(parts);assert.equal(sha(compressed),m.compressed_sha256);
 const parent=fs.realpathSync(os.tmpdir()),dir=fs.mkdtempSync(path.join(parent,'yunzhan-country-provider-'));fs.chmodSync(dir,0o700);const files={compressed:path.join(dir,'database.mmdb.gz'),manifest:path.join(dir,'manifest.json'),signature:path.join(dir,'manifest.sig'),public_key:path.join(dir,'original-public.pem')};
 for(const[n,raw]of Object.entries({compressed,manifest,signature:sig,public_key:pub}))fs.writeFileSync(files[n],raw,{flag:'wx',mode:0o600});const out=path.join(dir,'provider.json');fs.writeFileSync(out,JSON.stringify({ok:true,original_key_authority_verified:true,files})+'\n',{flag:'wx',mode:0o600});return out;
}
if(process.argv[1]&&fs.realpathSync(process.argv[1])===fileURLToPath(import.meta.url)){assert.equal(process.argv.length,2);console.log('YUNZHAN_COUNTRY_PREFIX_PROVIDER='+await prepareCountryProvider());}
