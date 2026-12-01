import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { validateManifest } from "../tools/lib.mjs";

const catalog = JSON.parse(await readFile(new URL("../dist/catalog-v1.json", import.meta.url), "utf8"));

test("requested deployment and professional groups are complete", () => {
  assert.equal(catalog.apps.filter((item) => item.category === "deployment").length, 19);
  assert.equal(catalog.apps.filter((item) => item.category === "professional").length, 21);
});

test("only integrated packages can be advertised as ready", () => {
  for (const item of catalog.apps.filter((app) => app.stage === "ready")) {
    assert.match(item.sha256, /^[a-f0-9]{64}$/);
    assert.match(item.package_url, /^https:\/\/raw\.githubusercontent\.com\/yunzhanlin\/yunzhan-apps\/main\/dist\//);
  }
});

test("legacy PHP packages cannot use host runtimes", async () => {
  const legacy = catalog.apps.filter((item) => item.id.startsWith("php-") && Number(item.id.split("-")[1]) <= 81);
  assert.equal(legacy.length,2);
  for(const item of legacy){
    const manifest=JSON.parse(await readFile(new URL('../dist/apps/'+item.id+'/'+item.version+'/manifest.json',import.meta.url),'utf8'));
    assert.equal(manifest.risk,'eol');assert.equal(manifest.delivery.provider,'compose');assert.equal(manifest.delivery.isolation,'legacy-container');
    assert.match(manifest.delivery.image,/@sha256:[a-f0-9]{64}$/);
  }
});

const currentLegacyReleases = [["php-80", "8.0.30-compat2"], ["php-81", "8.1.34-compat2"]]
  .filter(([id, version]) => catalog.apps.some(app => app.id === id && app.version === version));
assert.ok(currentLegacyReleases.length > 0, "the current catalogue must contain a verified PHP migration package");
for (const [id, version] of currentLegacyReleases) {
  test(id + " only accepts the pinned multi-architecture migration package", async () => {
    const path = `../dist/apps/${id}/${version}/manifest.json`;
    const manifest = JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
    assert.deepEqual(validateManifest(manifest), []);

    const mutations = [
      { id: "redis" },
      { version: version.replace(/2$/, "3") },
      { risk: "standard" },
      { delivery: { ...manifest.delivery, image: manifest.delivery.image.replace(/[a-f0-9]$/, "1") } },
      { compatibility: { ...manifest.compatibility, architectures: ["amd64"] } },
      { uninstall: { ...manifest.uninstall, preserve_data: false } },
      { required_panel_features: [] },
    ];
    for (const change of mutations) {
      assert.match(validateManifest({ ...manifest, ...change }).join("\n"), /Final legacy PHP compatibility package requires exact/);
    }
  });
}
