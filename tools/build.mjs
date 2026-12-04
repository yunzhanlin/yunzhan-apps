import {analyticsCampaignErrors} from './analytics-campaign-contract.mjs';
import {platformResourceAlertsErrors} from './platform-resource-alerts-contract.mjs';
import {nfsCurrentErrors} from './nfs-current-contract.mjs';
import {ftpCurrentErrors} from './ftp-current-contract.mjs';
import {diskCurrentErrors} from './disk-current-contract.mjs';
import {taskManagerErrors} from './task-manager-contract.mjs';
import {intrusionCurrentErrors} from './intrusion-current-contract.mjs';
import {ACTIVE_APPLICATION_COUNT,assertActiveApplications} from './active-apps.mjs';
import {dailyReportErrors} from './daily-report-contract.mjs';
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {existsSync,realpathSync} from "node:fs";
import { fileURLToPath } from "node:url";
import { canonical, pretty, sha256, validateManifest as validateHistoricalManifest } from "./lib.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
export const redisAOFReplayFeature = "redis-aof-transaction-replay-v1";
export function validatePublishedManifest(app) {
  if (!app || typeof app !== "object") return ["manifest object required"];
  const wafCountry = "waf-country-signed-data-v1";
  const wafDebian12 = "waf-country-debian12-v1";
  const wafUbuntuLTS = "waf-country-ubuntu-lts-v1";
  const wafOperations = "waf-operations-geo-v1";
  const features = app.required_panel_features;
  const wafFeature = new Map([
    ["2.6.0", wafCountry],
    ["2.6.1", wafDebian12],
    ["2.6.2", wafUbuntuLTS],
    ["2.7.0", wafOperations],
  ]).get(app.version);
  if ((app.id === "nginx-waf" && wafFeature) ||
      Object.hasOwn(app, "country_data_channel") ||
      (Array.isArray(features) && (features.includes(wafCountry) || features.includes(wafDebian12) || features.includes(wafUbuntuLTS) || features.includes(wafOperations)))) {
    const {country_data_channel: country, ...base} = app;
    const errors = validateHistoricalManifest({
      ...base, version: "2.5.2", required_panel_features: ["waf-bound-health-v1"],
    });
    if (app.id !== "nginx-waf" || !wafFeature || app.stage !== "ready" ||
        !Array.isArray(features) || features.length !== 1 || features[0] !== wafFeature ||
        !country || typeof country !== "object" || Array.isArray(country) ||
        Object.keys(country).length !== 2 || country.id !== "dbip-country-lite-v1" || country.format !== 1) {
      errors.push("Nginx WAF requires its exact signed country data channel and compiled handler");
    }
    if (app.version === "2.6.1" && (
        JSON.stringify(app.compatibility?.os) !== JSON.stringify(["debian-12", "debian-13", "ubuntu-24.04"]) ||
        JSON.stringify(app.compatibility?.architectures) !== JSON.stringify(["amd64", "arm64"]))) {
      errors.push("Nginx WAF 2.6.1 requires its exact Debian 12 compatibility contract");
    }
    if (["2.6.2", "2.7.0"].includes(app.version) && (
        JSON.stringify(app.compatibility?.os) !== JSON.stringify(["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"]) ||
        JSON.stringify(app.compatibility?.architectures) !== JSON.stringify(["amd64", "arm64"]))) {
      errors.push("Nginx WAF requires its exact supported Linux compatibility contract");
    }
    return errors;
  }
  const campaignErrors=analyticsCampaignErrors(app);
  if(campaignErrors!==null)return campaignErrors;
  const intrusionErrors = intrusionCurrentErrors(app);
  if (intrusionErrors !== null) return intrusionErrors;
  const nfsErrors=nfsCurrentErrors(app);
  if(nfsErrors!==null)return nfsErrors;
  const ftpErrors=ftpCurrentErrors(app);
  if(ftpErrors!==null)return ftpErrors;
  const diskErrors=diskCurrentErrors(app);
  if(diskErrors!==null)return diskErrors;
  const taskErrors=taskManagerErrors(app);
  if(taskErrors!==null)return taskErrors;
  const dailyErrors=dailyReportErrors(app);
  if(dailyErrors!==null)return dailyErrors;
  const platformErrors=platformResourceAlertsErrors(app);
  if(platformErrors!==null)return platformErrors;
  const historical = ["8.2.11", "8.2.11-compat1", "8.2.11-compat2"].includes(app.version);
  const hasFeature = Array.isArray(app.required_panel_features) && app.required_panel_features.includes(redisAOFReplayFeature);
  let newer = app.id === "redis" && !["8.2.10","8.2.10-compat1","8.2.11","8.2.11-compat1","8.2.11-compat2"].includes(app.version);
  newer ||= app.delivery?.target === "redis-8.2.11" && (app.id !== "redis" || !historical);
  if (!newer && !hasFeature) return validateHistoricalManifest(app);
  const {required_panel_features, ...base} = app;
  const errors = validateHistoricalManifest(base);
  const allowed = new Set(["schema_version","id","name","category","version","summary","stage","risk","delivery","compatibility","capabilities","health","uninstall","required_panel_features"]);
  if (Object.keys(app).some(key=>!allowed.has(key))) errors.push("unknown Redis AOF manifest field");
  if (app.id !== "redis" || app.version !== "8.2.11-compat3" || app.delivery?.provider !== "runtime" || app.delivery?.target !== "redis-8.2.11" || app.delivery?.manage_route !== "databases" || !Array.isArray(required_panel_features) || required_panel_features.length !== 1 || required_panel_features[0] !== redisAOFReplayFeature) errors.push("Redis AOF replay revision requires its exact version, runtime, route and repaired compiled handler");
  return errors;
}

async function build() {
const source = JSON.parse(await readFile(path.join(root, "registry/apps.json"), "utf8"));
if (source.schema_version !== 1 || !Array.isArray(source.apps)) throw new Error("registry/apps.json format is invalid");

assertActiveApplications(source.apps);
if(source.apps.length!==ACTIVE_APPLICATION_COUNT)throw Error('active catalogue must contain exactly 40 apps');
// Retain history for active applications only.
await mkdir(path.join(root, "dist"), { recursive: true });
const catalog = { schema_version: 1, generated_at: source.generated_at, repository: source.repository, apps: [] };
for (const app of [...source.apps].sort((a, b) => a.id.localeCompare(b.id))) {
  const errors = validatePublishedManifest(app);
  if (errors.length) throw new Error(`${app.id || "<unknown>"}: ${errors.join(", ")}`);
  const relative = `apps/${app.id}/${app.version}/manifest.json`;
  const body = pretty(app);
  const digest = sha256(body);
  // An existing version is immutable, including for signed manifests. This
  // prevents silently changing an application without an update notification.
  try {
    const previous = await readFile(path.join(root, "dist", relative), "utf8");
    if (previous !== body) throw new Error(`${app.id}@${app.version} already exists with different content; publish a new version`);
  } catch (error) { if (error.code !== "ENOENT") throw error; }
  await mkdir(path.join(root, "dist", "apps", app.id, app.version), { recursive: true });
  await writeFile(path.join(root, "dist", relative), body);
  await writeFile(path.join(root, "dist", `${relative}.sha256`), `${digest}  manifest.json\n`);
  catalog.apps.push({
    id: app.id,
    name: app.name,
    category: app.category,
    version: app.version,
    summary: app.summary,
    stage: app.stage,
    risk: app.risk,
    provider: app.delivery.provider,
    target: app.delivery.target,
    manage_route: app.delivery.manage_route,
    capabilities: app.capabilities,
    package_url: `https://raw.githubusercontent.com/yunzhanlin/yunzhan-apps/main/dist/${relative}`,
    sha256: digest,
  });
}
const catalogBody = pretty(catalog);
await writeFile(path.join(root, "dist/catalog-v1.json"), catalogBody);
await writeFile(path.join(root, "dist/catalog-v1.json.sha256"), `${sha256(catalogBody)}  catalog-v1.json\n`);
console.log(`built ${catalog.apps.length} deterministic application packages`);

}
if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(path.resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) await build();
