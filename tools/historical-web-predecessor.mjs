import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash,verify} from 'node:crypto';

export const historicalWebPredecessorPath='registry/reviewed-catalogs/before-daily142-redis3-candidate20261129';
const sha=raw=>createHash('sha256').update(raw).digest('hex');

// Original schema/reader regressions retain the complete authentic input they
// understood. The new publisher and signed732 consumer test today's40 separately.
export function historicalWebPredecessor(root) {
  const base=path.join(root,historicalWebPredecessorPath);
  const raw=fs.readFileSync(path.join(base,'dist/catalog-v1.json'));
  assert.equal(sha(raw),'ad9f9242a4f769566cba86cfe72e1de64ff173ac757c42a5488e203a91f48a8e');
  const key=fs.readFileSync(path.join(base,'signatures/catalog-v1.pub.pem'));
  assert.equal(sha(key),'659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75');
  assert(verify(null,raw,key,Buffer.from(fs.readFileSync(path.join(base,'signatures/catalog-v1.sig'),'utf8').trim(),'base64')));
  const catalog=JSON.parse(raw);assert.equal(catalog.apps.length,40);
  const apps=catalog.apps.map(item=>{
    const bytes=fs.readFileSync(path.join(base,'dist/apps',item.id,item.version,'manifest.json'));
    assert.equal(sha(bytes),item.sha256);
    const app=JSON.parse(bytes);assert.equal(app.id,item.id);assert.equal(app.version,item.version);return app;
  });
  return {catalog,apps};
}
