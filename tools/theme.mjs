// A separate distribution channel. Never modify dist/catalog-v1.json or its signature.
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from "node:crypto";
import {
  readFileSync as read,
  writeFileSync as write,
  mkdirSync,
} from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
const [op, dir, key, version = "1.0.0"] = process.argv.slice(2);
const sha = (b) => createHash("sha256").update(b).digest("hex");
const json = (v) => Buffer.from(JSON.stringify(v));
const name = "qingya-" + version + ".yztheme";
assert.match(version, /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/);
const data = JSON.parse(
  read(new URL("../themes/qingya/tokens.json", import.meta.url)),
);
assert.deepEqual(data, {
  layout: "airy",
  accent: "jade",
  icons: "outline",
  login: "mist",
  typography: "sans",
});
const mist = read(new URL("../themes/qingya/mist.jpg", import.meta.url));
assert.equal(
  sha(mist),
  "eed5a63647ace5310749b1ba762c80bcedd9aced311b1d01cb47e5ce66c8ef5e",
);
const artwork = {
  path: "mist.jpg",
  type: "image/jpeg",
  sha256: sha(mist),
  bytes: mist.toString("base64"),
};
const pkg = json({
  id: "qingya",
  version,
  author: "YZPanel",
  api_min: 1,
  api_max: 1,
  resources: [
    { path: "tokens.json", type: "tokens", sha256: sha(json(data)), data },
  ],
  artwork,
});
const catalog = json({ schema: 1, id: "qingya", version, sha256: sha(pkg) });
if (op === "test-key") {
  const pair = generateKeyPairSync("ed25519");
  write(dir, pair.privateKey.export({ format: "pem", type: "pkcs8" }), {
    mode: 0o600,
    flag: "wx",
  });
  write(dir + ".pub", pair.publicKey.export({ format: "pem", type: "spki" }), {
    flag: "wx",
  });
} else if (op === "build") {
  mkdirSync(dir, { recursive: true });
  write(join(dir, name), pkg);
  write(join(dir, "themes-v1.json"), catalog);
  write(
    join(dir, "themes-v1.sig"),
    sign(null, catalog, read(key)).toString("base64"),
  );
  console.log(sha(pkg), name);
} else if (op === "verify") {
  // Avoid formatting a full binary diff when a theme is damaged.
  assert(read(join(dir, name)).equals(pkg), "主题包内容不匹配");
  assert(read(join(dir, "themes-v1.json")).equals(catalog), "主题目录内容不匹配");
  assert(
    verify(
      null,
      catalog,
      createPublicKey(read(key)),
      Buffer.from(read(join(dir, "themes-v1.sig"), "ascii"), "base64"),
    ),
  );
  console.log("verified", sha(pkg));
} else
  throw new Error(
    "test-key FILE | build DIR PRIVATE_KEY [VERSION] | verify DIR PUBLIC_KEY [VERSION]",
  );
