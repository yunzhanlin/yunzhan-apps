import {pm2ConfigurationArchiveErrors,pm2ConfigurationArchiveFeature} from './pm2-configuration-archive-contract.mjs';
import {pm2MaintenanceErrors,pm2MaintenanceFeature}from './pm2-maintenance-contract.mjs';
import {pm2RootVendorErrors,pm2RootVendorFeature}from './pm2-root-vendor-contract.mjs';
import {memcachedUnixErrors,memcachedUnixFeature,memcachedUnixRetirementFeature} from './memcached-unix-contract.mjs';
import { createHash } from "node:crypto";
import { exactPHPSecurityPackage, phpSecurityErrors, phpSecurityFeature } from './php-security-contract.mjs';
import { exactPHPBoundedPackage, phpBoundedErrors, phpBoundedFeature } from './php-bounded-contract.mjs';
import { loadBalanceStreamErrors, loadBalanceStreamFeature } from './load-balance-stream-contract.mjs';
import { apacheNativeBodyErrors, apacheNativeBodyFeature, apacheNativeCCFeature, apacheCCArchiveFeature } from './apache-native-body-contract.mjs';
import { integrityKernelErrors, integrityKernelFeature, enterpriseKernelErrors, enterpriseKernelFeature } from './integrity-kernel-manifest.mjs';
import {filesSyncIndependentErrors,filesSyncIndependentFeature}from './files-sync-independent-manifest.mjs';
import {filesSyncUnpublishedErrors,filesSyncUnpublishedFeature}from './files-sync-unpublished-manifest.mjs';

export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function pretty(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export const idPattern = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const targetPattern = /^[a-z0-9][a-z0-9._-]{1,127}$/;
export const allowedProviders = new Set(["runtime", "compose", "panel-module"]);
export const allowedStages = new Set(["ready", "integration", "design"]);
export const allowedCategories = new Set(["deployment", "professional"]);
export const allowedProbes = new Set(["binary", "systemd", "tcp", "http", "panel-api"]);

const nativeLegacyPHPReleases = [
  {"id":"php-81","version":"8.1.34-compat1","target":"php-legacy-81-bookworm","image":"ghcr.io/yunzhanlin/yunzhan-apps-php81:8.1.34-compat1@sha256:5afb2145c6441b3a3f524fd7542b35f252d06d81525064ac16d67ae7568a3f2d"},
  {"id":"php-80","version":"8.0.30-compat1","target":"php-legacy-80-bullseye","image":"ghcr.io/yunzhanlin/yunzhan-apps-php80:8.0.30-compat1@sha256:984e0174e4cfb31348ddc7dbe762de771e16961b20fa23a89779e2e27b3670a3"},
  {"id":"php-56","version":"5.6.40-compat2","target":"php-legacy-56-stretch","image":"ghcr.io/yunzhanlin/yunzhan-apps-php56:5.6.40-compat2@sha256:6899f1a035633574ca09573da446be76a7fcd303566049fa60293ad442c8b9f8"},
  {"id":"php-70","version":"7.0.33-compat2","target":"php-legacy-70-stretch","image":"ghcr.io/yunzhanlin/yunzhan-apps-php70:7.0.33-compat2@sha256:d5fd374b5226e21940d2517ca0b3d8ecf24a7026a413a7a672b502a092f5b83e"},
  {"id":"php-71","version":"7.1.33-compat2","target":"php-legacy-71-stretch","image":"ghcr.io/yunzhanlin/yunzhan-apps-php71:7.1.33-compat2@sha256:71ba20833894aabe0ed1089ec94fdc098f7fc8979750c84d99cef1ff88f047c9"},
  {"id":"php-72","version":"7.2.34-compat2","target":"php-legacy-72-buster","image":"ghcr.io/yunzhanlin/yunzhan-apps-php72:7.2.34-compat2@sha256:f0912cb90007593fd8eae5ea842c03f536b8d89b770a4f85db75a906b5571625"},
  {"id":"php-73","version":"7.3.33-compat2","target":"php-legacy-73-buster","image":"ghcr.io/yunzhanlin/yunzhan-apps-php73:7.3.33-compat2@sha256:1eb9e3a0a3e87ed62ed6753d0163434e2f5ac4e25160410636ef8d79522b811e"},
  {"id":"php-74","version":"7.4.33-compat2","target":"php-legacy-74-bullseye","image":"ghcr.io/yunzhanlin/yunzhan-apps-php74:7.4.33-compat2@sha256:e186cbfc73ab5f3bb305b5be0db073f52e42855dcf8ff959993d4490edcef609"},
  {"id":"php-52","version":"5.2.17-compat2","target":"php-legacy-52-bookworm","image":"ghcr.io/yunzhanlin/yunzhan-apps-php52:5.2.17-compat2@sha256:0134be0181025424e737318227409208f4be3cc405641e443d839bc46ed7c604"},
  {"id":"php-53","version":"5.3.29-compat2","target":"php-legacy-53-bookworm","image":"ghcr.io/yunzhanlin/yunzhan-apps-php53:5.3.29-compat2@sha256:e55568758bc9d63603ba4ede0bedb88e87b173685806fa73c3e795be2350dff1"},
  {"id":"php-54","version":"5.4.45-compat2","target":"php-legacy-54-bookworm","image":"ghcr.io/yunzhanlin/yunzhan-apps-php54:5.4.45-compat2@sha256:25745de343faf6dd3c2fde3bb8729dd5475f42ae1064c178d56d07b9a2d0dd0d"},
  {"id":"php-55","version":"5.5.38-compat2","target":"php-legacy-55-bookworm","image":"ghcr.io/yunzhanlin/yunzhan-apps-php55:5.5.38-compat2@sha256:cec48405f9adb85e86a5aee8f5f4eb3da3396ab57d94a1544bb774b6832cf18d"},
  {"id":"php-74","version":"7.4.33-compat3","target":"php-legacy-74-bullseye-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php74:7.4.33-compat3@sha256:cce1df42ef6874ea19eab10615822a4677e44004bfc0b2c3e4ee23db475c3b9d"},
  {"id":"php-80","version":"8.0.30-compat2","target":"php-legacy-80-bullseye-compat2","image":"ghcr.io/yunzhanlin/yunzhan-apps-php80:8.0.30-compat2@sha256:6f1ded5a5e08fc7f31efc5416cc0b877d75f94f576ed0d44bbb8d78319da3eed"},
  {"id":"php-81","version":"8.1.34-compat2","target":"php-legacy-81-bookworm-compat2","image":"ghcr.io/yunzhanlin/yunzhan-apps-php81:8.1.34-compat2@sha256:afda4abcf8755a50879d77643533d1af624236711c6cdf4e40653b09cbfc0830"},
  {"id":"php-54","version":"5.4.45-compat3","target":"php-legacy-54-bookworm-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php54:5.4.45-compat3@sha256:bcf1f805ad860b67cf9f17a237fed90c08e7664b499094108c9f955e58e42dff"},
  {"id":"php-55","version":"5.5.38-compat3","target":"php-legacy-55-bookworm-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php55:5.5.38-compat3@sha256:bd8dd3c8cb2f43613ee2bb4765ab0615f0c7f21554d574a3c519663b0936e4f0"},
  {"id":"php-56","version":"5.6.40-compat3","target":"php-legacy-56-stretch-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php56:5.6.40-compat3@sha256:7e553b5f2aefc08cf85c3aca8dfc288807788a71e3297c26861ac51a78686756"},
  {"id":"php-70","version":"7.0.33-compat3","target":"php-legacy-70-stretch-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php70:7.0.33-compat3@sha256:0093801592dcee612cf05b204fab9e9fa01f7d05b32ab502b615d1d05595135c"},
  {"id":"php-71","version":"7.1.33-compat3","target":"php-legacy-71-stretch-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php71:7.1.33-compat3@sha256:c6c340bc90ddb39ccf613344894ec9afe6b8ce53518fb273dc3b95923f673ac2"},
  {"id":"php-72","version":"7.2.34-compat3","target":"php-legacy-72-buster-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php72:7.2.34-compat3@sha256:d65e1fade265eafd758563691161f9cae4895177fd00197aae1116b976c2756c"},
  {"id":"php-73","version":"7.3.33-compat3","target":"php-legacy-73-buster-compat3","image":"ghcr.io/yunzhanlin/yunzhan-apps-php73:7.3.33-compat3@sha256:d105bbce103e6b0bd002c5fe4b6ebfc7c3134af8217310d3e5ce9da6d7435661"},
];

export function validateManifest(app) {
  const errors = [];
  const pm2Errors=pm2ConfigurationArchiveErrors(app)??pm2RootVendorErrors(app)??pm2MaintenanceErrors(app);if(pm2Errors!==null)errors.push(...pm2Errors);
  const unpublishedErrors=filesSyncUnpublishedErrors(app);const copyErrors=unpublishedErrors===null?filesSyncIndependentErrors(app):unpublishedErrors;if(copyErrors!==null)errors.push(...copyErrors);
  const kernelErrors=integrityKernelErrors(app);if(kernelErrors!==null)errors.push(...kernelErrors);
  const enterpriseErrors=enterpriseKernelErrors(app);if(enterpriseErrors!==null)errors.push(...enterpriseErrors);
  if (app.schema_version !== 1) errors.push("schema_version must be 1");
  if (!idPattern.test(app.id || "")) errors.push("invalid id");
  if (typeof app.version !== "string" || app.version.length > 80 || !/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)) errors.push("invalid version");
  if (typeof app.name !== "string" || app.name.length < 2 || app.name.length > 80) errors.push("invalid name");
  if (!allowedCategories.has(app.category)) errors.push("invalid category");
  if (!allowedStages.has(app.stage)) errors.push("invalid stage");
  if (!allowedProviders.has(app.delivery?.provider)) errors.push("invalid provider");
  if (!targetPattern.test(app.delivery?.target || "")) errors.push("invalid delivery target");
  if (!allowedProbes.has(app.health?.probe)) errors.push("invalid health probe");
  if (!Array.isArray(app.capabilities) || app.capabilities.length < 1 || app.capabilities.length > 12) errors.push("invalid capabilities");
  const requirements=app.required_panel_features;
  const nfsArchiveFeature="nfs-site-archive-preflight-v1";
  const nfsVersion=/^(\d+)\.(\d+)\.(\d+)/.exec(app.version||"");
  const nfsNew=app.id==="nfs-manager"&&nfsVersion&&(Number(nfsVersion[1])>1||Number(nfsVersion[1])===1&&(Number(nfsVersion[2])>3||Number(nfsVersion[2])===3&&Number(nfsVersion[3])>=2));
  const nfsArchiveScope=app.id==="nfs-manager"&&app.version==="1.3.2"&&
    app.delivery?.provider==="panel-module"&&app.delivery?.target===app.id&&app.delivery?.manage_route==="app-modules"&&
    Array.isArray(requirements)&&requirements.length===1&&requirements[0]===nfsArchiveFeature;
  if((nfsNew||Array.isArray(requirements)&&requirements.includes(nfsArchiveFeature))&&!nfsArchiveScope)
    errors.push("NFS site archive preflight requires its exact reviewed 1.3.2 compiled handler");

  const archiveIDSFeature="network-ids-independent-archive-v1";
  const archiveIDSScope=app.id==="network-threat-detection"&&app.version==="1.3.4"&&
    app.delivery?.provider==="panel-module"&&app.delivery?.target===app.id&&app.delivery?.manage_route==="app-modules"&&
    Array.isArray(requirements)&&requirements.length===1&&requirements[0]===archiveIDSFeature;
  if((app.id==="network-threat-detection"&&app.version==="1.3.4"||
      Array.isArray(requirements)&&requirements.includes(archiveIDSFeature))&&!archiveIDSScope)
    errors.push("IDS independent archive requires its exact reviewed 1.3.4 compiled handler");

  const durableIDSFeature="network-ids-durable-stop-v1";
  const durableIDSScope=app.id==="network-threat-detection"&&app.version==="1.3.3"&&
    app.delivery?.provider==="panel-module"&&app.delivery?.target===app.id&&app.delivery?.manage_route==="app-modules"&&
    Array.isArray(requirements)&&requirements.length===1&&requirements[0]===durableIDSFeature;
  if((app.id==="network-threat-detection"&&app.version==="1.3.3"||
      Array.isArray(requirements)&&requirements.includes(durableIDSFeature))&&!durableIDSScope)
    errors.push("IDS durable event output requires its exact reviewed 1.3.3 compiled handler");

  const retirement="statistics-cursor-retirement-v1";
  const identity="statistics-request-identity-v1";
  const geography="statistics-geodata-v2";
  const maintenance="platform-maintenance-v1";
  const maintenanceFleet="platform-maintenance-fleet-check-v1";
  const disk="disk-inode-usage-v1";
  const hostDisk="disk-host-jobs-v1";
  const hostDiskCancelSeal="disk-host-cancel-seal-v1";
  const memcached="compose-memcached-digest-v1";
  const analyticsSession="analytics-session-lifecycle-v1";
  const analyticsClient="analytics-managed-client-address-v1";
  const analyticsRoute="analytics-route-readiness-v1";
  const analyticsNavigation="analytics-navigation-order-v1";
  const analyticsQuery="website-analytics-query-context-v1";
  const analyticsComparison="website-analytics-period-comparison-v1";
  const analyticsLayout="website-analytics-layout-heatmap-v1";
  const analyticsGeography="website-analytics-geography-v1";
  const analyticsSessionActivity="website-analytics-session-activity-v1";
  const analyticsScope=app.id==="website-analytics"&&app.delivery?.provider==="panel-module"&&app.delivery?.target===app.id&&app.delivery?.manage_route==="app-modules"&&Array.isArray(requirements)&&((app.version==="2.3.1"&&requirements.length===1&&requirements[0]===analyticsSession)||(app.version==="2.3.2"&&requirements.length===2&&new Set(requirements).size===2&&requirements.includes(analyticsSession)&&requirements.includes(analyticsClient))||(app.version==="2.4.0"&&requirements.length===3&&new Set(requirements).size===3&&[analyticsSession,analyticsClient,analyticsRoute].every(feature=>requirements.includes(feature)))||(app.version==="2.4.1"&&requirements.length===4&&new Set(requirements).size===4&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation].every(feature=>requirements.includes(feature)))||(app.version==="2.4.2"&&requirements.length===5&&new Set(requirements).size===5&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation,analyticsQuery].every(feature=>requirements.includes(feature)))||(app.version==="2.4.3"&&requirements.length===6&&new Set(requirements).size===6&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation,analyticsQuery,analyticsComparison].every(feature=>requirements.includes(feature)))||(app.version==="2.4.4"&&requirements.length===7&&new Set(requirements).size===7&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation,analyticsQuery,analyticsComparison,analyticsLayout].every(feature=>requirements.includes(feature)))||(app.version==="2.4.5"&&requirements.length===8&&new Set(requirements).size===8&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation,analyticsQuery,analyticsComparison,analyticsLayout,analyticsGeography].every(feature=>requirements.includes(feature)))||(app.version==="2.4.6"&&requirements.length===9&&new Set(requirements).size===9&&[analyticsSession,analyticsClient,analyticsRoute,analyticsNavigation,analyticsQuery,analyticsComparison,analyticsLayout,analyticsGeography,analyticsSessionActivity].every(feature=>requirements.includes(feature))));
  const hardening="hardening-reversible-journal-v1";
  const intrusion="intrusion-preserving-journal-v2";
  const intrusion0112="intrusion-upstream0112-v1";
  const intrusionDebian12 = "intrusion-debian12-v1";
  const intrusionUbuntu26 = "intrusion-ubuntu26-v1";
  const intrusionFeatures = {
    "1.1.0": [intrusion],
    "1.1.1": [intrusion, intrusion0112],
    "1.1.2": [intrusion, intrusion0112, intrusionDebian12],
    "1.1.3": [intrusion, intrusion0112, intrusionDebian12, intrusionUbuntu26],
  };
  const intrusionRequired = typeof app.version === "string" && Object.hasOwn(intrusionFeatures, app.version)
    ? intrusionFeatures[app.version] : [];
  const sameList = (actual, expected) => Array.isArray(actual) &&
    actual.length === expected.length && expected.every((value, index) => value === actual[index]);
  const intrusionScope = app.id === "anti-intrusion" && app.delivery?.provider === "panel-module" &&
    app.delivery?.target === "intrusion-prevention" && app.delivery?.manage_route === "security" &&
    intrusionRequired.length > 0 && sameList(requirements, intrusionRequired) &&
    (app.version !== "1.1.2" || (
      sameList(app.compatibility?.os, ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"]) &&
      sameList(app.compatibility?.architectures, ["amd64", "arm64"])
    )) &&
    (app.version !== "1.1.3" || (
      sameList(app.compatibility?.os, ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"]) &&
      sameList(app.compatibility?.architectures, ["amd64", "arm64"])
    ));
  const wafHealth="waf-bound-health-v1";
  const wafCountry="waf-country-signed-data-v1";
  const wafDebian12="waf-country-debian12-v1";
  const wafUbuntuLTS="waf-country-ubuntu-lts-v1";
  const wafCountryFeature = new Map([
    ["2.6.0", wafCountry],
    ["2.6.1", wafDebian12],
    ["2.6.2", wafUbuntuLTS],
  ]).get(app.version) ?? "";
  const runtimePackage="runtime-package-version-v1";
  const dockerMetricsFeature = "docker-container-metrics-v1";
  const dockerEngineFeature = "docker-engine-29101-v1";
  const dockerEngineVersion = "29.10.1-compat1";
  const ftpHistoryFeature = "pure-ftpd-transfer-history-v1";
  const dailyReportScheduleFeature = "daily-report-schedule-v1";
  const dockerMetricsScope = app.id === "docker-manager" && app.version === "1-compat2" &&
    app.delivery?.provider === "runtime" && app.delivery?.target === "docker-auto" &&
    app.delivery?.manage_route === "docker" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === dockerMetricsFeature;
  const dockerEngineScope = app.id === "docker-manager" && app.version === dockerEngineVersion &&
    app.delivery?.provider === "runtime" && app.delivery?.target === "docker-auto" &&
    app.delivery?.manage_route === "docker" && app.health?.probe === "systemd" && app.health?.target === "docker.service" &&
    Array.isArray(requirements) && requirements.length === 2 &&
    requirements[0] === dockerMetricsFeature && requirements[1] === dockerEngineFeature;
  const siteDiagnosisApacheFeature="site-diagnosis-apache-v1";
  const taskOpenSSHFeature="task-openssh-inventory-v1";
  const taskSysVFeature="task-sysv-startup-v1";
  const taskInventoryFeature="task-host-inventory-v1";
  const userAccessOverview="user-access-overview-v1";
  const siteDiagnosisIngress="site-diagnosis-ingress-v1";
  const phpProcessPolicy="php-fpm-process-policy-v1";
  const mobileNative="mobile-native-delivery-v132";
  const mobileNative133="mobile-native-delivery-v133";
  const mobileWeb140="mobile-web-workspace-v140";
  const memcachedImage="memcached:1.6.45-alpine@sha256:9e4de012dc607573052061c0bcb38abc775e1dd59b24e7ac38d1892842094aaf";
  const memcachedScope=app.id==="memcached"&&app.version==="1.6.45-compat2"&&app.delivery?.provider==="compose";
  const memcachedUnixScope=app.id==="memcached"&&app.version==="1.6.45-compat4"&&app.delivery?.provider==="compose";
  const unixErrors=memcachedUnixErrors(app);if(unixErrors!==null)errors.push(...unixErrors);
  const streamErrors=loadBalanceStreamErrors(app);if(streamErrors!==null)errors.push(...streamErrors);
  const apacheErrors=apacheNativeBodyErrors(app);if(apacheErrors!==null)errors.push(...apacheErrors);
  const runtimePackageScope=app.id==="nginx"&&app.version==="1.30.6-compat1"&&app.delivery?.provider==="runtime";
  const phpSecurityScope=exactPHPSecurityPackage(app);
  const phpBoundedScope=exactPHPBoundedPackage(app),boundedErrors=phpBoundedErrors(app);
  errors.push(...(boundedErrors===null?phpSecurityErrors(app):boundedErrors));
  if(Object.hasOwn(app,"required_panel_features")){
    if(!Array.isArray(requirements)||requirements.length<1||requirements.length>(analyticsScope&&app.version==="2.4.6"?9:8)||new Set(requirements).size!==requirements.length||requirements.some(feature=>typeof feature!=="string"||!idPattern.test(feature))||(app.delivery?.provider!=="panel-module"&&!memcachedScope&&!memcachedUnixScope&&!runtimePackageScope&&!dockerMetricsScope&&!dockerEngineScope&&!phpSecurityScope&&!phpBoundedScope))errors.push("invalid required panel features");
    if(Array.isArray(requirements)&&requirements.some(feature=>feature!==nfsArchiveFeature&&feature!==archiveIDSFeature&&feature!==durableIDSFeature&&feature!==retirement&&feature!==identity&&feature!==geography&&feature!==maintenance&&feature!==maintenanceFleet&&feature!==disk&&feature!==hostDisk&&feature!==hostDiskCancelSeal&&feature!==memcached&&feature!==memcachedUnixFeature&&feature!==memcachedUnixRetirementFeature&&feature!==analyticsSession&&feature!==analyticsClient&&feature!==analyticsRoute&&feature!==analyticsNavigation&&feature!==analyticsQuery&&feature!==analyticsComparison&&feature!==analyticsLayout&&feature!==analyticsGeography&&feature!==analyticsSessionActivity&&feature!==integrityKernelFeature&&feature!==enterpriseKernelFeature&&feature!==filesSyncIndependentFeature&&feature!==filesSyncUnpublishedFeature&&feature!==hardening&&feature!==intrusion&&feature!==intrusion0112&&feature!==intrusionDebian12&&feature!==intrusionUbuntu26&&feature!==wafHealth&&feature!==wafCountry&&feature!==wafDebian12&&feature!==wafUbuntuLTS&&feature!==runtimePackage&&feature!==mobileNative&&feature!==mobileNative133&&feature!==mobileWeb140&&feature!==phpSecurityFeature&&feature!==phpBoundedFeature&&feature!==loadBalanceStreamFeature&&feature!==apacheNativeBodyFeature&&feature!==apacheNativeCCFeature&&feature!==apacheCCArchiveFeature&&feature!==pm2MaintenanceFeature&&feature!==pm2RootVendorFeature&&feature!==pm2ConfigurationArchiveFeature&&feature!==phpProcessPolicy&&feature!==siteDiagnosisIngress&&feature!==userAccessOverview&&feature!==taskInventoryFeature&&feature!==taskSysVFeature&&feature!==taskOpenSSHFeature&&feature!==siteDiagnosisApacheFeature&&feature!==dockerMetricsFeature&&feature!==dockerEngineFeature&&feature!==ftpHistoryFeature&&feature!==dailyReportScheduleFeature))errors.push("required panel feature has no reviewed implementation");
    if(Array.isArray(requirements)&&requirements.includes(wafHealth)&&(app.id!=="nginx-waf"||app.version!=="2.5.2"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||requirements.length!==1))errors.push("site-bound health handler belongs only to exact Nginx WAF2.5.2");
    if(Array.isArray(requirements)&&requirements.some(feature=>feature===intrusion||feature===intrusion0112||feature===intrusionDebian12||feature===intrusionUbuntu26)&&!intrusionScope)errors.push("intrusion handlers require the exact reviewed version, fixed target and complete ordered feature declaration");
    if(Array.isArray(requirements)&&requirements.includes(hardening)&&(app.id!=="system-hardening"||app.version!=="1.1.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||requirements.length!==1))errors.push("reversible hardening journal handler belongs only to exact system-hardening1.1.0");
    if(Array.isArray(requirements)&&requirements.includes(analyticsSession)&&!analyticsScope)errors.push("analytics session handler requires the complete exact reviewed 2.3.1,2.3.2 or2.4.0 application identity");
    if(Array.isArray(requirements)&&requirements.includes(analyticsClient)&&(!analyticsScope||!["2.3.2","2.4.0","2.4.1","2.4.2","2.4.3","2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("managed client-address handler belongs only to exact website-analytics2.3.2 or2.4.0");
    if(Array.isArray(requirements)&&requirements.includes(analyticsRoute)&&(!analyticsScope||!["2.4.0","2.4.1","2.4.2","2.4.3","2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("route readiness belongs only to exact website-analytics2.4.0 and all three compiled handlers");
    if(Array.isArray(requirements)&&requirements.includes(analyticsNavigation)&&(!analyticsScope||!["2.4.1","2.4.2","2.4.3","2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("navigation ordering belongs only to exact website-analytics2.4.1 and all four compiled handlers");
    if(Array.isArray(requirements)&&requirements.includes(analyticsQuery)&&(!analyticsScope||!["2.4.2","2.4.3","2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("query context requires exact website-analytics2.4.2 and all five compiled handlers");
    if(Array.isArray(requirements)&&requirements.some(feature=>feature===retirement||feature===identity||feature===geography)&&(app.id!=="website-statistics-v2"||app.delivery?.target!==app.id))errors.push("statistics handler requirement belongs only to website-statistics-v2");
    if(Array.isArray(requirements)&&requirements.includes(maintenance)&&(app.id!=="platform-ops"||!["1.3.0","1.3.1"].includes(app.version)||app.delivery?.target!==app.id))errors.push("maintenance handler requires exact platform-ops identity");
    if(Array.isArray(requirements)&&requirements.includes(maintenanceFleet)&&(app.id!=="platform-ops"||app.version!=="1.3.1"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("fleet handler requires exact platform-ops1.3.1 identity");
    if(Array.isArray(requirements)&&requirements.includes(disk)&&(app.id!=="disk-analysis"||!["1.3.0","1.4.0","1.4.1"].includes(app.version)||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("inode usage handler belongs only to exact reviewed disk-analysis1.3.0,1.4.0 or1.4.1");
    if(Array.isArray(requirements)&&requirements.includes(hostDisk)&&(app.id!=="disk-analysis"||!["1.4.0","1.4.1"].includes(app.version)||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("host disk handler belongs only to exact reviewed disk-analysis1.4.0 or1.4.1");
    if(Array.isArray(requirements)&&requirements.includes(hostDiskCancelSeal)&&(app.id!=="disk-analysis"||app.version!=="1.4.1"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("confirmed cancel closure belongs only to exact disk-analysis1.4.1 and its fixed executor target");
  }
  const phpProcessScope = app.id === "php-code-security" && app.version === "1.3.1" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === phpProcessPolicy;
  if ((app.id === "php-code-security" && app.version === "1.3.1" ||
       Array.isArray(requirements) && requirements.includes(phpProcessPolicy)) && !phpProcessScope) {
    errors.push("PHP process policy requires the exact reviewed 1.3.1 module");
  }
  const siteDiagnosisScope = app.id === "site-diagnosis" && app.version === "1.3.0" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === siteDiagnosisIngress;
  if ((app.id === "site-diagnosis" && app.version === "1.3.0" ||
       Array.isArray(requirements) && requirements.includes(siteDiagnosisIngress)) && !siteDiagnosisScope) {
    errors.push("Managed ingress diagnosis requires the exact reviewed 1.3.0 module");
  }
  const userAccessScope = app.id === "user-manager" && app.version === "1.3.2" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === userAccessOverview;
  if ((app.id === "user-manager" && app.version === "1.3.2" ||
       Array.isArray(requirements) && requirements.includes(userAccessOverview)) && !userAccessScope) {
    errors.push("Account permissions requires the exact reviewed 1.3.2 module");
  }
  const taskInventoryScope = app.id === "task-manager" && app.version === "1.3.0" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === taskInventoryFeature;
  if ((app.id === "task-manager" && app.version === "1.3.0" ||
       Array.isArray(requirements) && requirements.includes(taskInventoryFeature)) && !taskInventoryScope) {
    errors.push("Task Manager inventories require the exact reviewed 1.3.0 module");
  }
  const taskSysVScope = app.id === "task-manager" && app.version === "1.3.1" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === taskSysVFeature;
  if ((app.id === "task-manager" && app.version === "1.3.1" ||
       Array.isArray(requirements) && requirements.includes(taskSysVFeature)) && !taskSysVScope) {
    errors.push("Task Manager inventories require the exact reviewed 1.3.1 module");
  }
  const taskOpenSSHScope = app.id === "task-manager" && app.version === "1.3.2" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === taskOpenSSHFeature;
  if ((app.id === "task-manager" && app.version === "1.3.2" ||
       Array.isArray(requirements) && requirements.includes(taskOpenSSHFeature)) && !taskOpenSSHScope) {
    errors.push("Task Manager inventories require the exact reviewed 1.3.2 module");
  }
  const siteDiagnosisApacheScope = app.id === "site-diagnosis" && app.version === "1.3.1" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === siteDiagnosisApacheFeature;
  if ((app.id === "site-diagnosis" && app.version === "1.3.1" ||
       Array.isArray(requirements) && requirements.includes(siteDiagnosisApacheFeature)) && !siteDiagnosisApacheScope) {
    errors.push("Apache website diagnosis requires the exact reviewed 1.3.1 module");
  }
  if ((app.id==="website-analytics"&&app.version==="2.4.3"||Array.isArray(requirements)&&requirements.includes(analyticsComparison))&&!(analyticsScope&&["2.4.3","2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("period comparison requires its exact website-analytics manifest");
  if ((app.id === "docker-manager" && ["1-compat2", dockerEngineVersion].includes(app.version) ||
       Array.isArray(requirements) && requirements.some(feature => feature === dockerMetricsFeature || feature === dockerEngineFeature)) && !dockerMetricsScope&&!dockerEngineScope) {
    errors.push("Docker metrics or fixed engine require one exact reviewed runtime package");
  }
  const ftpHistoryScope = app.id === "pure-ftpd" && ["1.0.54-compat7", "1.0.54-compat8"].includes(app.version) &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === ftpHistoryFeature;
  if ((app.id === "pure-ftpd" && ["1.0.54-compat7", "1.0.54-compat8"].includes(app.version) ||
       Array.isArray(requirements) && requirements.includes(ftpHistoryFeature)) && !ftpHistoryScope) {
    errors.push("Pure-FTPd history requires the exact reviewed Pure-FTPd module version");
  }
  const dailyReportScheduleScope = app.id === "daily-report" && app.version === "1.4.1" &&
    app.delivery?.provider === "panel-module" && app.delivery?.target === app.id &&
    app.delivery?.manage_route === "app-modules" && Array.isArray(requirements) &&
    requirements.length === 1 && requirements[0] === dailyReportScheduleFeature;
  if ((app.id === "daily-report" && app.version === "1.4.1" ||
       Array.isArray(requirements) && requirements.includes(dailyReportScheduleFeature)) && !dailyReportScheduleScope) {
    errors.push("Daily Report schedule requires the exact reviewed 1.4.1 module");
  }
  if ((app.id==="website-analytics"&&app.version==="2.4.4"||Array.isArray(requirements)&&requirements.includes(analyticsLayout))&&!(analyticsScope&&["2.4.4","2.4.5","2.4.6"].includes(app.version)))errors.push("layout heatmap requires its exact website-analytics manifest");
  if ((app.id==="website-analytics"&&app.version==="2.4.5"||Array.isArray(requirements)&&requirements.includes(analyticsGeography))&&!(analyticsScope&&["2.4.5","2.4.6"].includes(app.version)))errors.push("geography requires its exact website-analytics manifest");
  if ((app.id==="website-analytics"&&app.version==="2.4.6"||Array.isArray(requirements)&&requirements.includes(analyticsSessionActivity))&&!(analyticsScope&&app.version==="2.4.6"))errors.push("session activity requires the exact website-analytics2.4.6 package");
  // Only exact published mobile identities are legacy-compatible. A new label
  // cannot borrow old delivery metadata or a foreign fixed executor target.
  const mobileScope=app.id==="mobile"||app.delivery?.target==="mobile-pwa";
  const legacyMobile=["1.0","1.0-compat1","1.1.0","1.2.0","1.3.0"];
  if(mobileScope&&!legacyMobile.includes(app.version)||Array.isArray(requirements)&&requirements.some(feature=>feature===mobileNative||feature===mobileNative133||feature===mobileWeb140)){
    const expected=app.version==="1.3.2"?mobileNative:app.version==="1.3.3"?mobileNative133:app.version==="1.4.0"?mobileWeb140:"";
    if(!expected||app.id!=="mobile"||app.delivery?.provider!=="panel-module"||app.delivery?.target!=="mobile-pwa"||app.delivery?.manage_route!=="app-modules"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==expected)errors.push("mobile application requires its own exact native delivery or web workspace handler");
  }
  // An exact native target cannot borrow an old/foreign package label to evade
  // the compiled handler. Keep historical Nginx endpoints immutable, while new
  // programme/revision identities require an independently reviewed binding.
  let newNginx=false;
  if(app.id==="nginx"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,30n,6n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("Nginx runtime package version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    newNginx=comparison>=0;
  }
  if(newNginx||app.delivery?.target==="nginx-1.30.6"||Array.isArray(requirements)&&requirements.includes(runtimePackage)){
    if(!runtimePackageScope||app.delivery?.target!=="nginx-1.30.6"||app.delivery?.manage_route!=="sites"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==runtimePackage)errors.push("Nginx1.30.6-compat1 requires its exact native target and compiled runtime/package version handler");
  }
  if(app.id==="nginx-waf"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[2n,5n,2n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("WAF health version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&!wafCountryFeature&&(app.version!=="2.5.2"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==wafHealth))errors.push("Nginx WAF2.5.2 requires its exact independently compiled site-bound health handler");
  }
  if(app.id==="anti-intrusion"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,1n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("intrusion version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&!intrusionScope)errors.push("intrusion requires its exact reviewed version, compiled handlers and platform scope");
  }
  if(app.id==="system-hardening"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,1n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("hardening version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&(app.version!=="1.1.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==hardening))errors.push("hardening1.1.0 requires its exact independently compiled reversible journal handler");
  }
  // A new application revision cannot borrow the previous collector merely
  // by changing its advertised version. Preserve the historical2.3.0 package.
  if(app.id==="website-analytics"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[2n,3n,1n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("analytics session version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&!analyticsScope)errors.push("analytics2.3.1,2.3.2 and2.4.0 require their exact independently compiled complete handler declarations");
  }
  // This is ONE reviewed Compose ABI, not a general provider exemption.
  // Only the immutable published compat1 and exact pinned compat2 are reviewed;
  // aliases/future revisions must get an explicit handler review, not inherit it.
  if(app.id==="memcached"&&!["1.6.45-compat1","1.6.45-compat2","1.6.45-compat4"].includes(app.version))errors.push("Memcached application revision has no reviewed exact handler");
  if(!memcachedUnixScope&&(memcachedScope||app.id==="memcached"&&app.version==="1.6.45-compat2"||Array.isArray(requirements)&&requirements.includes(memcached))){
    if(!memcachedScope||app.delivery?.target!=="memcached-cache"||app.delivery?.manage_route!=="docker"||Object.hasOwn(app.delivery??{},"isolation")||app.delivery?.image!==memcachedImage||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==memcached)errors.push("Memcached compat2 requires its exact fixed OCI index, single handler and Compose template");
  }
  if(app.id==="disk-analysis"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,3n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("disk usage version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0){
      if(app.version==="1.3.0"){
        if(!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==disk)errors.push("disk analysis1.3 needs bounded inode allocation handler");
      }else if(app.version==="1.4.0"){
        if(!Array.isArray(requirements)||requirements.length!==2||!requirements.includes(disk)||!requirements.includes(hostDisk))errors.push("disk analysis1.4 needs both inode usage and independent host job handlers");
      }else if(app.version==="1.4.1"){
        if(!Array.isArray(requirements)||requirements.length!==3||!requirements.includes(disk)||!requirements.includes(hostDisk)||!requirements.includes(hostDiskCancelSeal))errors.push("disk analysis1.4.1 needs inode usage, independent host jobs and confirmed cancel closure handlers");
      }else errors.push("disk analysis new format requires exact reviewed1.3.0,1.4.0 or1.4.1, not aliases or unreviewed revisions");
    }
  }
  if(app.id==="platform-ops"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,3n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("maintenance version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&(!Array.isArray(requirements)||(app.version==="1.3.0"?requirements.length!==1||!requirements.includes(maintenance):app.version==="1.3.1"?requirements.length!==2||!requirements.includes(maintenance)||!requirements.includes(maintenanceFleet):true)))errors.push("maintenance requires its exact versioned feature set");
  }
  if(app.id==="website-statistics-v2"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[2n,4n,1n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("statistics version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&(!Array.isArray(requirements)||!requirements.includes(retirement)))errors.push("new statistics package requires the actual cursor-retirement panel handler");
    const identityFloor=[2n,5n,0n];let identityComparison=0;
    for(let i=0;i<Math.max(parts.length,identityFloor.length);i++){const a=parts[i]??0n,b=identityFloor[i]??0n;if(a!==b){identityComparison=a>b?1:-1;break;}}
    if(identityComparison>=0){
      if(!Array.isArray(requirements)||!requirements.includes(identity))errors.push("statistics2.5 requires the actual request identity, migration and gzip panel handler");
      if(app.version!=="2.5.0"&&app.version!=="2.6.0")errors.push("statistics new format requires exact reviewed2.5.0 or2.6.0, not aliases or unreviewed revisions");
    }
  }
  const countryPresent=Object.hasOwn(app,"country_data_channel"),countryRequired=Array.isArray(requirements)&&(requirements.includes(wafCountry)||requirements.includes(wafDebian12)||requirements.includes(wafUbuntuLTS));
  if(countryPresent||countryRequired||app.id==="nginx-waf"&&wafCountryFeature){
    const channel=app.country_data_channel;
    if(app.id!=="nginx-waf"||!wafCountryFeature||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||Object.keys(app.delivery??{}).sort().join(",")!=="manage_route,provider,target"||!sameList(requirements,[wafCountryFeature])||!channel||typeof channel!=="object"||Array.isArray(channel)||Object.keys(channel).sort().join(",")!=="format,id"||channel.id!=="dbip-country-lite-v1"||channel.format!==1||Object.hasOwn(app,"geo_data_channel"))errors.push("country data requires an exact Nginx WAF version, its compiled handler and fixed signed channel; no URLs, keys, scripts or unrelated city authority");
  }
  if(app.id==="nginx-waf"&&app.version==="2.6.1"&&(
      !sameList(app.compatibility?.os,["debian-12","debian-13","ubuntu-24.04"])||
      !sameList(app.compatibility?.architectures,["amd64","arm64"])))errors.push("Nginx WAF 2.6.1 requires its exact Debian 12 compatibility contract");
  if(app.id==="nginx-waf"&&app.version==="2.6.2"&&(
      !sameList(app.compatibility?.os,["debian-12","debian-13","ubuntu-22.04","ubuntu-24.04","ubuntu-26.04"])||
      !sameList(app.compatibility?.architectures,["amd64","arm64"])))errors.push("Nginx WAF 2.6.2 requires its exact Ubuntu LTS compatibility contract");
  const geoPresent=Object.hasOwn(app,"geo_data_channel"),geoRequired=Array.isArray(requirements)&&requirements.includes(geography);
  if(geoPresent||geoRequired||app.id==="website-statistics-v2"&&app.version==="2.6.0"){
    const channel=app.geo_data_channel;
    if(app.id!=="website-statistics-v2"||app.version!=="2.6.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||!geoRequired||!channel||typeof channel!=="object"||Array.isArray(channel)||Object.keys(channel).sort().join(",")!=="format,id"||channel.id!=="dbip-city-lite-v1"||channel.format!==1)errors.push("geography requires exact2.6 with bounded-reader ABI and fixed signed data channel; no URLs, keys or scripts");
  }
  if (!Array.isArray(app.compatibility?.os) || !app.compatibility.os.length) errors.push("missing compatible os");
  if (!Array.isArray(app.compatibility?.architectures) || !app.compatibility.architectures.length) errors.push("missing architectures");
  if (typeof app.uninstall?.preserve_data !== "boolean" || typeof app.uninstall?.reference_check !== "boolean") errors.push("invalid uninstall policy");
  if (app.delivery?.provider === "compose" && !app.delivery.image) errors.push("compose package needs an image");
  if ((app.id === "phpmyadmin" && app.version === "5.2.3-compat2") || app.delivery?.target === "phpmyadmin-523") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "phpmyadmin" || app.version !== "5.2.3-compat2" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "phpmyadmin-523" || d?.manage_route !== "databases" ||
        d?.image !== "phpmyadmin:5.2.3-apache@sha256:f54a37b908b26caa7032c4eb0c7f3495fdd90208a06eed9c4b2c8e691dd1662c" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("phpMyAdmin 5.2.3 requires its exact official patched dual-architecture recipe");
    }
  }
  if ((app.id === "phpmyadmin" && app.version === "5.2.3-compat3") || app.delivery?.target === "phpmyadmin-523-php8337") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "phpmyadmin" || app.version !== "5.2.3-compat3" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "phpmyadmin-523-php8337" || d?.manage_route !== "databases" ||
        d?.image !== "phpmyadmin:5.2.3-apache@sha256:fdc649bd0f1aeef696807e6fe26fb727ccb82aea8505cf2740719b0132ab4fcd" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("phpMyAdmin 5.2.3 requires its exact official PHP 8.3.37 recipe");
    }
  }
  if ((app.id === "openlitespeed" && app.version === "1.9.4-compat2") || app.delivery?.target === "openlitespeed-194") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "openlitespeed" || app.version !== "1.9.4-compat2" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "openlitespeed-194" || d?.manage_route !== "docker" ||
        d?.image !== "ghcr.io/yunzhanlin/yunzhan-apps-openlitespeed:1.9.4-lsphp83-compat2@sha256:a3f4cdafd5581e83d3deb4d50ef1b003a1164142f545652f7ae540bf18c2fd82" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("OpenLiteSpeed 1.9.4 requires its exact patched dual-architecture recipe");
    }
  }
  if ((app.id === "openlitespeed" && app.version === "1.9.4-compat3") || app.delivery?.target === "openlitespeed-194-php8337") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "openlitespeed" || app.version !== "1.9.4-compat3" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "openlitespeed-194-php8337" || d?.manage_route !== "docker" ||
        d?.image !== "litespeedtech/openlitespeed:1.9.4-lsphp83@sha256:628ae67acd413213d28bfa553bd333e1bd2f655aad0919a2f000eb16103dda83" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("OpenLiteSpeed 1.9.4 requires its official PHP 8.3.37 recipe");
    }
  }
  if ((app.id === "rabbitmq" && app.version === "4.4.0-compat1") || app.delivery?.target === "rabbitmq-440") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "rabbitmq" || app.version !== "4.4.0-compat1" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "rabbitmq-440" || d?.manage_route !== "docker" ||
        d?.image !== "rabbitmq:4.4.0-management-alpine@sha256:4841f6384ef8313c3594cd3f2e9f40c10805f8a61c45f08a9a5d9ddea8199267" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("RabbitMQ 4.4 requires its exact official dual-architecture image");
    }
  }
  if ((app.id === "mongodb" && app.version === "8.0.38-compat1") || app.delivery?.target === "mongodb-8038") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "mongodb" || app.version !== "8.0.38-compat1" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "mongodb-8038" || d?.manage_route !== "docker" ||
        d?.image !== "mongo:8.0.38-noble@sha256:76a93cc399d05709baeea4e55385749657aa0085ad5b497c851380778eccea2c" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("MongoDB 8.0.38 requires its exact official dual-architecture image");
    }
  }
  if ((app.id === "elasticsearch" && app.version === "9.1.4-compat2") || app.delivery?.target === "elasticsearch-snapshot") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "elasticsearch" || app.version !== "9.1.4-compat2" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "elasticsearch-snapshot" || d?.manage_route !== "docker" ||
        d?.image !== "docker.elastic.co/elasticsearch/elasticsearch:9.1.4@sha256:62a245d92e8d14440e1e43a1b4f08d37aef316d82f198b4f878985948aa2d1d8" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("Elasticsearch 9.1.4 snapshots requires its exact official dual-architecture image");
    }
  }
  if ((app.id === "elasticsearch" && app.version === "9.5.7-compat1") || app.delivery?.target === "elasticsearch-957-snapshot") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "elasticsearch" || app.version !== "9.5.7-compat1" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "elasticsearch-957-snapshot" || d?.manage_route !== "docker" ||
        d?.image !== "docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:8aa3b18f6a26880f4c2fa1ffb37a48213e201b0b6a1a47412c66b1f5d533de91" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("Elasticsearch 9.1.4 snapshots requires its exact official dual-architecture image");
    }
  }
  const delivery = app.delivery;
  const recipe = nativeLegacyPHPReleases.find(item =>
    item.target === delivery?.target || (item.id === app.id && item.version === app.version));
  const architectures = app.compatibility?.architectures;
  const nativeLegacyPHP = recipe && app.id === recipe.id && app.version === recipe.version &&
    app.risk === "eol" && delivery?.target === recipe.target && delivery?.provider === "compose" &&
    delivery?.manage_route === "docker" && delivery?.isolation === "legacy-container" &&
    delivery?.image === recipe.image && Array.isArray(architectures) &&
    architectures.length === 2 && architectures.includes("amd64") && architectures.includes("arm64");
  if (app.risk === "eol" && !nativeLegacyPHP && (app.delivery?.provider !== "compose" || app.delivery?.isolation !== "legacy-container" || !/^php-legacy-(52|53|54|55|56|70|71|72|73|74|80|81)$/.test(app.delivery?.target || "") || !/^devilbox\/php-fpm:[0-9.]+-mods@sha256:[a-f0-9]{64}$/.test(app.delivery?.image || ""))) errors.push("EOL PHP requires the fixed isolated container contract");
  if (recipe && !nativeLegacyPHP) errors.push("invalid native legacy PHP recipe");
  if (Object.hasOwn(app, "rule_data_channel")) {
    const channel = app.rule_data_channel;
    if (app.id !== "network-threat-detection" || app.delivery?.provider !== "panel-module" || app.delivery?.target !== app.id || Object.hasOwn(app, "rule_feeds") || !channel || typeof channel !== "object" || Array.isArray(channel) || Object.keys(channel).sort().join(",") !== "engine,format,id" || channel.id !== "et-open-web-bsd-v1" || channel.format !== 1 || channel.engine !== "suricata-8.0") errors.push("rule data channel requires the fixed passive IDS ABI without URLs, scripts or inline feeds");
  }
  return errors;
}
