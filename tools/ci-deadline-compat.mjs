// Historical-byte comparison only. The executing runner keeps its reviewed
// twenty-minute deadline; unknown changes never normalize to historical proof.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const priorHTTPSRunnerSHA = '948fb862a143078e1428fc9d4a4ca18397a134938bef96f61ea24ae03bc1664e';
export const boundedHTTPSRunnerSHA = 'e1f55b70ff121508d74f07e3ca215ba5205f9db2b3373a820d59947367ecb37e';
const comment = "  // Keep the complete immutable suite and every fixture assertion. Its\n  // growing Core package exceeds Go's implicit ten-minute test deadline on\n  // slower hosted runners; use a fixed bounded twenty minutes per package.\n";
const before = "spawnSync(go,['test','-overlay='+overlay,...args.slice(1)],";
const after = "spawnSync(go,['test','-overlay='+overlay,...args.slice(1),'-timeout=20m'],";
export function priorHTTPSRunnerDeadline(raw) {
  assert(Buffer.isBuffer(raw));
  if (sha(raw) === priorHTTPSRunnerSHA) return raw;
  assert.equal(sha(raw), boundedHTTPSRunnerSHA, 'Unreviewed runner bytes cannot be historical evidence');
  let text = raw.toString();
  for (const [from, to] of [[comment, ''], [after, before]]) {
    assert.equal(text.split(from).length, 2);
    text = text.replace(from, () => to);
  }
  assert.equal(sha(text), priorHTTPSRunnerSHA);
  return Buffer.from(text);
}
