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

test("kernel protection packages retain their data and their application-specific health route", async () => {
  const ids = new Set(["website-tamper-proof", "enterprise-tamper-proof"]);
  const releases = catalog.apps.filter(app => ids.has(app.id) && app.version === "1.5.0");
  assert.ok(releases.length > 0);
  for (const { id, version } of releases) {
    const manifest = JSON.parse(await readFile(new URL(`../dist/apps/${id}/${version}/manifest.json`, import.meta.url), "utf8"));
    assert.deepEqual(validateManifest(manifest), []);
    const guard = /kernel protection requires the exact application/;
    assert.match(validateManifest({ ...manifest, uninstall: { ...manifest.uninstall, preserve_data: false } }).join("\n"), guard);
    assert.match(validateManifest({ ...manifest, uninstall: { ...manifest.uninstall, reference_check: false } }).join("\n"), guard);
    assert.match(validateManifest({ ...manifest, health: { ...manifest.health, target: "/api/app-modules/site-diagnosis" } }).join("\n"), guard);
  }
});
