import { validateManifest } from "../tools/lib.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { validatePublishedManifest } from "../tools/build.mjs";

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

test("the WAF 2.6.0 release binds its exact signed country channel", async () => {
  const path = "../dist/apps/nginx-waf/2.6.0/manifest.json";
  const manifest = JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
  assert.deepEqual(validatePublishedManifest(manifest), []);
  const variants = [
    {...manifest, version: "2.6.0-compat1"},
    {...manifest, id: "apache-waf"},
    {...manifest, delivery: {...manifest.delivery, manage_route: "sites"}},
    {...manifest, country_data_channel: {id: "dbip-country-lite-v1", format: 2}},
    {...manifest, country_data_channel: {...manifest.country_data_channel, url: "https://example.invalid"}},
    {...manifest, required_panel_features: ["waf-bound-health-v1"]},
    {...manifest, required_panel_features: [...manifest.required_panel_features, "waf-bound-health-v1"]},
  ];
  const {country_data_channel: removed, ...missingChannel} = manifest;
  variants.push(missingChannel);
  for (const variant of variants) assert.notDeepEqual(validatePublishedManifest(variant), []);
});

test("Nginx WAF 2.6.1 accepts only the explicit Debian 12 compatibility contract", async () => {
  const path = "../dist/apps/nginx-waf/2.6.1/manifest.json";
  const manifest = JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
  assert.deepEqual(validatePublishedManifest(manifest), []);
  const invalid = [
    {...manifest, version: "2.6.0"},
    {...manifest, version: "2.6.1-preview"},
    {...manifest, required_panel_features: ["waf-country-signed-data-v1"]},
    {...manifest, compatibility: {...manifest.compatibility, os: ["debian-13", "ubuntu-24.04"]}},
    {...manifest, compatibility: {...manifest.compatibility, architectures: ["amd64"]}},
    {...manifest, compatibility: {...manifest.compatibility, os: ["debian-12", "debian-13", "ubuntu-22.04"]}},
  ];
  for (const item of invalid) assert.notDeepEqual(validatePublishedManifest(item), []);
});

const currentLegacyReleases = [["php-80", "8.0.30-compat3"], ["php-81", "8.1.34-compat3"]]
  .filter(([id, version]) => catalog.apps.some(app => app.id === id && app.version === version));
assert.ok(currentLegacyReleases.length > 0, "the current catalogue must contain a verified PHP migration package");
for (const [id, version] of currentLegacyReleases) {
  test(id + " only accepts the pinned multi-architecture migration package", async () => {
    const path = `../dist/apps/${id}/${version}/manifest.json`;
    const manifest = JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
    assert.deepEqual(validateManifest(manifest), []);

    const mutations = [
      { id: "redis" },
      { version: version.replace(/3$/, "2") },
      { risk: "standard" },
      { delivery: { ...manifest.delivery, image: manifest.delivery.image.replace(/[a-f0-9]$/, c => c === "1" ? "0" : "1") } },
      { compatibility: { ...manifest.compatibility, architectures: ["amd64"] } },
      { uninstall: { ...manifest.uninstall, preserve_data: false } },
      { required_panel_features: [] },
    ];
    for (const change of mutations) {
      assert.match(validateManifest({ ...manifest, ...change }).join("\n"), /Final legacy PHP compatibility package requires exact/);
    }
  });
}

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

test("PHP code security 1.3.1 keeps its site scope and data retention policy", async () => {
  const path = "../dist/apps/php-code-security/1.3.1/manifest.json";
  const manifest = JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
  assert.deepEqual(validateManifest(manifest), []);
  const scope = /PHP-FPM process policy belongs only to the exact supported application/;
  for (const changes of [
    { id: "php-82" },
    { required_panel_features: [] },
    { health: { ...manifest.health, target: "/api/app-modules/site-diagnosis" } },
    { uninstall: { ...manifest.uninstall, preserve_data: false } },
    { uninstall: { ...manifest.uninstall, reference_check: false } },
  ]) {
    assert.match(validateManifest({ ...manifest, ...changes }).join("\n"), scope);
  }
});

test("Apache WAF 2.5.1 retains private archive authority and original data", async () => {
  const manifest = JSON.parse(await readFile(new URL("../dist/apps/apache-waf/2.5.1/manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(validateManifest(manifest), []);
  for (const change of [
    { id: "nginx-waf" },
    { required_panel_features: manifest.required_panel_features.slice(0, 2) },
    { required_panel_features: [...manifest.required_panel_features].reverse() },
    { health: { ...manifest.health, target: "/api/software/nginx-waf/config" } },
    { uninstall: { ...manifest.uninstall, preserve_data: false } },
  ]) {
    assert.match(validateManifest({ ...manifest, ...change }).join("\n"), /requires the fixed private archive/);
  }
});
