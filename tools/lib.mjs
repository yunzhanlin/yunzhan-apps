import { loadBalanceStreamErrors, loadBalanceStreamFeature } from './load-balance-stream-contract.mjs';
import {memcachedUnixErrors,memcachedUnixFeature,memcachedUnixRetirementFeature} from './memcached-unix-contract.mjs';
import { createHash } from "node:crypto";
import { exactPHPSecurityPackage, exactPHPNovemberPackage, phpSecurityErrors, phpSecurityFeature, phpNovemberFeature } from './php-security-contract.mjs';
import { exactPHPBoundedPackage, phpBoundedErrors, phpBoundedFeature } from './php-bounded-contract.mjs';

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

const fileMonitorPolicyWorkspace = 'file-monitor-policy-workspace-v1';
const fileMonitorEventSnapshot = 'file-monitor-event-snapshot-v1';
const fileMonitorPolicyPagination = 'file-monitor-policy-pagination-v1';
const fileMonitorBaselineRestore = 'file-monitor-baseline-restore-v1';
const fileMonitorRestoreUndo = 'file-monitor-restore-undo-v1';
const fileMonitorFeatures = new Map([
  ['1.4.2', [fileMonitorPolicyWorkspace]],
  ['1.4.3', [fileMonitorPolicyWorkspace, fileMonitorEventSnapshot]],
  ['1.4.4', [fileMonitorPolicyWorkspace, fileMonitorEventSnapshot, fileMonitorPolicyPagination]],
  ['1.4.5', [fileMonitorPolicyWorkspace, fileMonitorEventSnapshot, fileMonitorPolicyPagination, fileMonitorBaselineRestore]],
  ['1.4.6', [fileMonitorPolicyWorkspace, fileMonitorEventSnapshot, fileMonitorPolicyPagination, fileMonitorBaselineRestore, fileMonitorRestoreUndo]],
]);
const fileMonitorFields = new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);

const legacyPHPFinalPackages = new Map([
  ["php-80@8.0.30-compat2", {
    version: "8.0.30-compat2",
    target: "php-legacy-80-bullseye-compat2",
    image: "ghcr.io/yunzhanlin/yunzhan-apps-php80:8.0.30-compat2@sha256:6f1ded5a5e08fc7f31efc5416cc0b877d75f94f576ed0d44bbb8d78319da3eed",
  }],
  ["php-80", {
    version: "8.0.30-compat3",
    target: "php-legacy-80-bullseye-compat3",
    image: "ghcr.io/yunzhanlin/yunzhan-apps-php80:8.0.30-compat3@sha256:e2ec01a096983db42180c56364809290fe0a16fa6ee425170592fa9822ede3da",
  }],
  ["php-81@8.1.34-compat2", {
    version: "8.1.34-compat2",
    target: "php-legacy-81-bookworm-compat2",
    image: "ghcr.io/yunzhanlin/yunzhan-apps-php81:8.1.34-compat2@sha256:afda4abcf8755a50879d77643533d1af624236711c6cdf4e40653b09cbfc0830",
  }],
  ["php-81", {
    version: "8.1.34-compat3",
    target: "php-legacy-81-bookworm-compat3",
    image: "ghcr.io/yunzhanlin/yunzhan-apps-php81:8.1.34-compat3@sha256:789cd7a22912c55d17e153b599e1fb24bcfbbbedc92d1e6a32d2711d862898e1",
  }],
]);
const legacyPHPFilesSyncFeature = "legacy-php-files-sync-v1";

const kernelProtectionFeatures = new Map([
  ["website-tamper-proof", "integrity-kernel-inode-journal-v1"],
  ["enterprise-tamper-proof", "enterprise-integrity-kernel-ownership-v1"],
]);
const kernelProtectionFeatureNames = new Set(kernelProtectionFeatures.values());

const analytics246Features = [
  'analytics-session-lifecycle-v1',
  'analytics-managed-client-address-v1',
  'analytics-route-readiness-v1',
  'analytics-navigation-order-v1',
  'website-analytics-query-context-v1',
  'website-analytics-period-comparison-v1',
  'website-analytics-layout-heatmap-v1',
  'website-analytics-geography-v1',
  'website-analytics-session-activity-v1',
];

function exactAnalyticsFeatures(app, features) {
  if (app.id !== 'website-analytics' || app.delivery?.provider !== 'panel-module' ||
      app.delivery?.target !== app.id || app.delivery?.manage_route !== 'app-modules') return false;
  const expected = app.version === '2.3.1' ? analytics246Features.slice(0, 1)
    : app.version === '2.4.6' ? analytics246Features : null;
  return Boolean(expected && Array.isArray(features) && features.length === expected.length &&
    new Set(features).size === features.length && expected.every(feature => features.includes(feature)));
}

const apacheArchiveFeatures = [
  "apache-native-body-site-transactions-v1",
  "apache-native-cc-site-transactions-v1",
  "apache-cc-log-archive-v1",
];

export function validateManifest(app) {
  const errors = [];
  const requested = Array.isArray(app.required_panel_features) ? app.required_panel_features : [];
  const monitorFeatures = fileMonitorFeatures.get(app.version);
  if ((app.id === 'file-monitor' && monitorFeatures) ||
      requested.includes(fileMonitorPolicyWorkspace) || requested.includes(fileMonitorEventSnapshot) ||
      requested.includes(fileMonitorPolicyPagination) || requested.includes(fileMonitorBaselineRestore) || requested.includes(fileMonitorRestoreUndo)) {
    if (Object.keys(app).some(key => !fileMonitorFields.has(key))) errors.push('unknown file monitor manifest field');
    if (app.id !== 'file-monitor' || !monitorFeatures
        || app.delivery?.provider !== 'panel-module' || app.delivery?.target !== 'file-monitor' || app.delivery?.manage_route !== 'app-modules'
        || app.health?.probe !== 'panel-api' || app.health?.target !== '/api/app-modules/file-monitor'
        || requested.length !== monitorFeatures.length || requested.some((item, index) => item !== monitorFeatures[index])) {
      errors.push('file monitor requires the reviewed release identity and its exact features');
    }
  }
  if (app.schema_version !== 1) errors.push("schema_version must be 1");
  if (!idPattern.test(app.id || "")) errors.push("invalid id");
  if (typeof app.version !== "string" || app.version.length > 80 || !/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)) errors.push("invalid version");
  if (typeof app.name !== "string" || app.name.length < 2 || app.name.length > 80) errors.push("invalid name");
  if (!allowedCategories.has(app.category)) errors.push("invalid category");
  if (!allowedStages.has(app.stage)) errors.push("invalid stage");
  if (!allowedProviders.has(app.delivery?.provider)) errors.push("invalid provider");
  if (!targetPattern.test(app.delivery?.target || "")) errors.push("invalid delivery target");
  if (!allowedProbes.has(app.health?.probe)) errors.push("invalid health probe");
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
  if ((app.id === "elasticsearch" && app.version === "9.5.7-compat1") || app.delivery?.target === "elasticsearch-957-snapshot") {
    const d = app.delivery;
    const arch = app.compatibility?.architectures;
    if (app.id !== "elasticsearch" || app.version !== "9.5.7-compat1" || app.risk !== "maintained" ||
        d?.provider !== "compose" || d?.target !== "elasticsearch-957-snapshot" || d?.manage_route !== "docker" ||
        d?.image !== "docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:8aa3b18f6a26880f4c2fa1ffb37a48213e201b0b6a1a47412c66b1f5d533de91" || Object.keys(d).sort().join(",") !== "image,manage_route,provider,target" ||
        !Array.isArray(arch) || arch.length !== 2 || !arch.includes("amd64") || !arch.includes("arm64")) {
      errors.push("Elasticsearch 9.5.7 snapshots require the exact official dual-architecture image");
    }
  }
  if (!Array.isArray(app.capabilities) || app.capabilities.length < 1 || app.capabilities.length > 12) errors.push("invalid capabilities");
  const requirements=app.required_panel_features;
  const networkIDSArchive = "network-ids-independent-archive-v1";
  const filesSyncFeatures = ["files-sync-root-independent-backup-v1", "files-sync-unpublished-retention-v1"];
  const filesSyncPlanPreview = "files-sync-saved-plan-preview-v1";
  const filesSyncRevisions = {"2.0.2": filesSyncFeatures, "2.0.3": [...filesSyncFeatures, filesSyncPlanPreview]};
  const legacyPHPFinalPackage = legacyPHPFinalPackages.get(app.id + "@" + app.version) ?? legacyPHPFinalPackages.get(app.id);
  const legacyPHPFinalIdentity = legacyPHPFinalPackage && app.version === legacyPHPFinalPackage.version;
  const legacyPHPFinalScope = legacyPHPFinalIdentity && app.delivery?.provider === "compose";
  const dockerLegacyFeatures=["docker-container-metrics-v1","docker-engine-29101-v1"];
  const dockerFeatures=[...dockerLegacyFeatures,"docker-volume-references-v1"];
  const dockerRequirements = new Map([
    ["29.10.1-compat1", dockerLegacyFeatures],
    ["29.10.1-compat2", dockerFeatures],
  ]);
  const dockerExpected = dockerRequirements.get(app.version);
  const dockerScope = app.id === "docker-manager" && dockerExpected && app.delivery?.provider === "runtime";
  if ((app.id === "docker-manager" && dockerExpected) || Array.isArray(requirements) && requirements.some(x => dockerFeatures.includes(x))) {
    if (!dockerScope || app.delivery?.target !== "docker-auto" || app.delivery?.manage_route !== "docker" ||
        app.health?.probe !== "systemd" || app.health?.target !== "docker.service" || !Array.isArray(requirements) ||
        requirements.length !== dockerExpected.length || dockerExpected.some((feature, index) => feature !== requirements[index])) {
      errors.push("Docker package requires its exact Engine and management handlers");
    }
  }

  const siteDiagnosisApacheFeature = "site-diagnosis-apache-v1";
  const siteDiagnosisHistoryFeature = "site-diagnosis-history-v1";
  const siteDiagnosisHTTPSRedirectFeature = "site-diagnosis-https-redirect-v1";
  const siteDiagnosisRevisions = {
    "1.3.1": [siteDiagnosisApacheFeature],
    "1.3.2": [siteDiagnosisApacheFeature, siteDiagnosisHistoryFeature],
    "1.3.3": [siteDiagnosisApacheFeature, siteDiagnosisHistoryFeature, siteDiagnosisHTTPSRedirectFeature],
  };
  const needsSiteDiagnosisReview = app.id === "site-diagnosis" && Object.hasOwn(siteDiagnosisRevisions, app.version) ||
    Array.isArray(requirements) && requirements.some(feature => feature === siteDiagnosisApacheFeature || feature === siteDiagnosisHistoryFeature || feature === siteDiagnosisHTTPSRedirectFeature);
  if (needsSiteDiagnosisReview && (app.id !== "site-diagnosis" || !Object.hasOwn(siteDiagnosisRevisions, app.version) ||
      app.delivery?.provider !== "panel-module" || app.delivery?.target !== "site-diagnosis" ||
      app.delivery?.manage_route !== "app-modules" || canonical(requirements) !== canonical(siteDiagnosisRevisions[app.version]))) {
    errors.push("website diagnosis requires its exact reviewed module and corresponding handlers");
  }
  const retirement="statistics-cursor-retirement-v1";
  const identity="statistics-request-identity-v1";
  const geography="statistics-geodata-v2";
  const maintenance="platform-maintenance-v1";
  const maintenanceFleet="platform-maintenance-fleet-check-v1";
  const disk="disk-inode-usage-v1";
  const hostDisk="disk-host-jobs-v1";
  const memcached="compose-memcached-digest-v1";
  const phpProcessPolicy = "php-fpm-process-policy-v1";
  const analyticsScope = exactAnalyticsFeatures(app, requirements);
  const userAccessOverview = "user-access-overview-v1";
  const pm2ConfigurationArchive = "pm2-configuration-archive-v1";
  const appKernelFeature = kernelProtectionFeatures.get(app.id);
  const usesKernelFeature = Array.isArray(requirements) &&
    requirements.some(feature => kernelProtectionFeatureNames.has(feature));
  const hardening="hardening-reversible-journal-v1";
  const intrusion="intrusion-preserving-journal-v2";
  const wafHealth="waf-bound-health-v1";
  const runtimePackage="runtime-package-version-v1";
  const mobileNative="mobile-native-delivery-v132";
  const mobileWeb="mobile-web-workspace-v140";
  const memcachedImage="memcached:1.6.45-alpine@sha256:9e4de012dc607573052061c0bcb38abc775e1dd59b24e7ac38d1892842094aaf";
  const memcachedScope=app.id==="memcached"&&app.version==="1.6.45-compat2"&&app.delivery?.provider==="compose";
  const memcachedUnixScope=app.id==="memcached"&&app.version==="1.6.45-compat4"&&app.delivery?.provider==="compose";
  const unixErrors=memcachedUnixErrors(app);if(unixErrors!==null)errors.push(...unixErrors);
  const streamErrors = loadBalanceStreamErrors(app);
  if (streamErrors !== null) errors.push(...streamErrors);
  const runtimePackageScope=app.id==="nginx"&&app.version==="1.30.6-compat1"&&app.delivery?.provider==="runtime";
  const phpSecurityScope=exactPHPSecurityPackage(app)||exactPHPNovemberPackage(app);
  const phpBoundedScope=exactPHPBoundedPackage(app),boundedErrors=phpBoundedErrors(app);
  errors.push(...(boundedErrors===null?phpSecurityErrors(app):boundedErrors));
  if(Object.hasOwn(app,"required_panel_features")){
    if(!Array.isArray(requirements)||requirements.length<1||requirements.length>(analyticsScope && app.version === "2.4.6" ? 9 : 8)||new Set(requirements).size!==requirements.length||requirements.some(feature=>typeof feature!=="string"||!idPattern.test(feature))||(app.delivery?.provider!=="panel-module"&&!memcachedScope&&!memcachedUnixScope&&!runtimePackageScope&&!phpSecurityScope&&!phpBoundedScope&&!dockerScope&&!legacyPHPFinalScope))errors.push("invalid required panel features");
    if(Array.isArray(requirements)&&requirements.some(feature=>feature!==retirement&&feature!==identity&&feature!==geography&&feature!==maintenance&&feature!==maintenanceFleet&&feature!==disk&&feature!==hostDisk&&feature!==memcached&&feature!==memcachedUnixFeature&&feature!==memcachedUnixRetirementFeature&&!analytics246Features.includes(feature)&&feature!==fileMonitorPolicyWorkspace&&feature!==fileMonitorEventSnapshot&&feature!==fileMonitorPolicyPagination&&feature!==fileMonitorBaselineRestore&&feature!==fileMonitorRestoreUndo&&feature!==pm2ConfigurationArchive&&feature!==loadBalanceStreamFeature&&feature!==hardening&&feature!==intrusion&&feature!==wafHealth&&feature!==runtimePackage&&feature!==mobileNative&&feature!==mobileWeb&&feature!==phpSecurityFeature&&feature!==phpNovemberFeature&&feature!==phpBoundedFeature&&!filesSyncFeatures.includes(feature)&&feature!==filesSyncPlanPreview&&feature!==siteDiagnosisApacheFeature&&feature!==siteDiagnosisHistoryFeature&&feature!==siteDiagnosisHTTPSRedirectFeature&&feature!==userAccessOverview&&feature!==legacyPHPFilesSyncFeature&&feature!==phpProcessPolicy&&!apacheArchiveFeatures.includes(feature)&&!kernelProtectionFeatureNames.has(feature)&&feature!==networkIDSArchive&&!dockerFeatures.includes(feature)))errors.push("required panel feature has no reviewed implementation");
    if(Array.isArray(requirements)&&requirements.includes(wafHealth)&&(app.id!=="nginx-waf"||app.version!=="2.5.2"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||requirements.length!==1))errors.push("site-bound health handler belongs only to exact Nginx WAF2.5.2");
    if(Array.isArray(requirements)&&requirements.includes(intrusion)&&(app.id!=="anti-intrusion"||app.version!=="1.1.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!=="intrusion-prevention"||app.delivery?.manage_route!=="security"||requirements.length!==1))errors.push("preserving intrusion journal belongs only to exact anti-intrusion1.1.0 and its fixed executor target");
    if(Array.isArray(requirements)&&requirements.includes(hardening)&&(app.id!=="system-hardening"||app.version!=="1.1.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||requirements.length!==1))errors.push("reversible hardening journal handler belongs only to exact system-hardening1.1.0");
    if (Array.isArray(requirements) && requirements.some(feature => analytics246Features.includes(feature)) && !analyticsScope) errors.push("analytics capabilities require their exact reviewed website analytics identity");
    if(Array.isArray(requirements)&&requirements.some(feature=>feature===retirement||feature===identity||feature===geography)&&(app.id!=="website-statistics-v2"||app.delivery?.target!==app.id))errors.push("statistics handler requirement belongs only to website-statistics-v2");
    if(Array.isArray(requirements)&&requirements.includes(maintenance)&&(app.id!=="platform-ops"||!["1.3.0","1.3.1"].includes(app.version)||app.delivery?.target!==app.id))errors.push("maintenance handler belongs only to exact platform-ops1.3.0");
    if(Array.isArray(requirements)&&requirements.includes(disk)&&(app.id!=="disk-analysis"||!["1.3.0","1.4.0"].includes(app.version)||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("inode usage handler belongs only to exact disk-analysis1.3.0 or1.4.0");
    if(Array.isArray(requirements)&&requirements.includes(hostDisk)&&(app.id!=="disk-analysis"||app.version!=="1.4.0"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="app-modules"))errors.push("host disk handler belongs only to exact disk-analysis1.4.0");
  }
  if ((app.id === "files-sync" && Object.hasOwn(filesSyncRevisions, app.version)) ||
      (Array.isArray(requirements) && requirements.some(feature => filesSyncFeatures.includes(feature) || feature === filesSyncPlanPreview))) {
    const expected = {
      category: "professional",
      stage: "ready",
      risk: "privileged",
      delivery: {"provider": "panel-module", "target": "files-sync", "manage_route": "app-modules"},
      compatibility: {"os": ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"], "architectures": ["amd64", "arm64"]},
      health: {"probe": "panel-api", "target": "/api/app-modules/files-sync"},
      uninstall: {"preserve_data": true, "reference_check": true},
    };
    if (app.id !== "files-sync" || !Object.hasOwn(filesSyncRevisions, app.version) ||
        canonical(requirements) !== canonical(filesSyncRevisions[app.version]) ||
        Object.entries(expected).some(([key, value]) => canonical(app[key]) !== canonical(value))) {
      errors.push("Files Sync requires the fixed delivery settings and handlers of the exact signed version");
    }
  }
  if (app.id === "user-manager" && app.version === "1.3.2" ||
      Array.isArray(requirements) && requirements.includes(userAccessOverview)) {
    if (app.id !== "user-manager" || app.version !== "1.3.2" || app.delivery?.provider !== "panel-module" ||
        app.delivery?.target !== app.id || app.delivery?.manage_route !== "app-modules" ||
        !Array.isArray(requirements) || requirements.length !== 1 || requirements[0] !== userAccessOverview) {
      errors.push("user access overview requires the exact User Manager 1.3.2 manifest");
    }
  }
  if ((app.id === "pm2-manager" && app.version === "7.0.4-compat12") ||
      (Array.isArray(requirements) && requirements.includes(pm2ConfigurationArchive))) {
    if (app.id !== "pm2-manager" || app.version !== "7.0.4-compat12" ||
        app.delivery?.provider !== "panel-module" || app.delivery?.target !== app.id ||
        app.delivery?.manage_route !== "app-modules" || !Array.isArray(requirements) ||
        requirements.length !== 1 || requirements[0] !== pm2ConfigurationArchive) {
      errors.push("PM2 configuration archive requires the exact 7.0.4-compat12 manifest");
    }
  }
  if ((app.id === "php-code-security" && app.version === "1.3.1") ||
      (Array.isArray(requirements) && requirements.includes(phpProcessPolicy))) {
    if (app.id !== "php-code-security" || app.version !== "1.3.1" ||
        app.delivery?.provider !== "panel-module" || app.delivery?.target !== app.id ||
        app.delivery?.manage_route !== "app-modules" || !Array.isArray(requirements) ||
        requirements.length !== 1 || requirements[0] !== phpProcessPolicy ||
        app.category !== "professional" || app.stage !== "ready" || app.risk !== "maintained" ||
        canonical(app.health) !== canonical({ probe: "panel-api", target: "/api/app-modules/php-code-security" }) ||
        canonical(app.uninstall) !== canonical({ preserve_data: true, reference_check: true })) {
      errors.push("PHP-FPM process policy belongs only to the exact supported application");
    }
  }
  if ((app.id === "apache-waf" && app.version === "2.5.1") ||
      (Array.isArray(requirements) && requirements.some(feature => apacheArchiveFeatures.includes(feature)))) {
    if (app.id !== "apache-waf" || app.version !== "2.5.1" || app.category !== "professional" ||
        app.stage !== "ready" || app.risk !== "privileged" ||
        canonical(app.delivery) !== canonical({ provider: "panel-module", target: "apache-waf", manage_route: "app-modules" }) ||
        canonical(app.health) !== canonical({ probe: "panel-api", target: "/api/software/apache-waf/config" }) ||
        canonical(app.uninstall) !== canonical({ preserve_data: true, reference_check: true }) ||
        canonical(requirements) !== canonical(apacheArchiveFeatures) ||
        canonical(app.compatibility) !== canonical({
          os: ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"],
          architectures: ["amd64", "arm64"],
        })) {
      errors.push("Apache WAF 2.5.1 requires the fixed private archive, body and CC handlers");
    }
  }
  if ((appKernelFeature && app.version === "1.5.0") || usesKernelFeature) {
    if (!appKernelFeature || app.version !== "1.5.0" ||
        app.delivery?.provider !== "panel-module" || app.delivery?.target !== app.id ||
        app.delivery?.manage_route !== "app-modules" || !Array.isArray(requirements) ||
        requirements.length !== 1 || requirements[0] !== appKernelFeature ||
        app.category !== "professional" || app.stage !== "ready" || app.risk !== "privileged" ||
        canonical(app.health) !== canonical({ probe: "panel-api", target: "/api/app-modules/" + app.id }) ||
        canonical(app.uninstall) !== canonical({ preserve_data: true, reference_check: true })) {
      errors.push("kernel protection requires the exact application, ownership feature, health route and data retention policy");
    }
  }
  if ((app.id === "network-threat-detection" && app.version === "1.3.4") ||
      (Array.isArray(requirements) && requirements.includes(networkIDSArchive))) {
    const expected = {
      id: "network-threat-detection",
      version: "1.3.4",
      category: "professional",
      stage: "ready",
      risk: "privileged",
      delivery: {"provider": "panel-module", "target": "network-threat-detection", "manage_route": "app-modules"},
      compatibility: {"os": ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"], "architectures": ["amd64", "arm64"]},
      health: {"probe": "panel-api", "target": "/api/app-modules/network-threat-detection"},
      uninstall: {"preserve_data": true, "reference_check": false},
      rule_data_channel: {"id": "et-open-web-bsd-v1", "format": 1, "engine": "suricata-8.0"},
      required_panel_features: [networkIDSArchive],
    };
    if (Object.entries(expected).some(([key, value]) => canonical(app[key]) !== canonical(value))) {
      errors.push("Network Threat Detection 1.3.4 requires the fixed private archive and signed passive rule channel");
    }
  }
  // Only exact published mobile identities are legacy-compatible. A new label
  // cannot borrow old delivery metadata or a foreign fixed executor target.
  const mobileScope=app.id==="mobile"||app.delivery?.target==="mobile-pwa";
  const legacyMobile=["1.0","1.0-compat1","1.1.0","1.2.0","1.3.0"];
  if (mobileScope && !legacyMobile.includes(app.version) || Array.isArray(requirements) && requirements.some(feature => feature === mobileNative || feature === mobileWeb)) {
    const expected = {"1.3.2": mobileNative, "1.4.0": mobileWeb}[app.version];
    if (app.id !== "mobile" || !expected || app.delivery?.provider !== "panel-module" || app.delivery?.target !== "mobile-pwa" || app.delivery?.manage_route !== "app-modules" || !Array.isArray(requirements) || requirements.length !== 1 || requirements[0] !== expected) {
      errors.push("exact mobile version requires its own compiled delivery handler");
    }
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
    if(comparison>=0&&(app.version!=="2.5.2"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||app.delivery?.manage_route!=="security"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==wafHealth))errors.push("Nginx WAF2.5.2 requires its exact independently compiled site-bound health handler");
  }
  if(app.id==="anti-intrusion"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,1n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("intrusion version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&(app.version!=="1.1.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!=="intrusion-prevention"||app.delivery?.manage_route!=="security"||!Array.isArray(requirements)||requirements.length!==1||requirements[0]!==intrusion))errors.push("intrusion1.1.0 requires its exact independently compiled process-lifetime bound journal handler");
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
    if (comparison >= 0 && !analyticsScope) errors.push("website analytics requires the exact reviewed version and all its handlers");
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
      }else errors.push("disk analysis new format requires exact reviewed1.3.0 or1.4.0, not aliases or unreviewed revisions");
    }
  }
  if (app.id==="platform-ops" && app.version==="1.3.1" || Array.isArray(requirements) && requirements.includes(maintenanceFleet)) {
    const expected={
      id:"platform-ops", version:"1.3.1", name:"Platform Ops", category:"professional", stage:"ready", risk:"privileged",
      delivery:{provider:"panel-module",target:"platform-ops",manage_route:"app-modules"},
      health:{probe:"panel-api",target:"/api/app-modules/platform-ops"},
      uninstall:{preserve_data:true,reference_check:true},
      compatibility:{os:["debian-12","debian-13","ubuntu-22.04","ubuntu-24.04","ubuntu-26.04"],architectures:["amd64","arm64"]},
      required_panel_features:[maintenance,maintenanceFleet],
    };
    for(const [key,value] of Object.entries(expected))
      if(canonical(app[key])!==canonical(value))errors.push("platform fleet maintenance requires exact " + key);
  }
  if(app.id==="platform-ops"&&typeof app.version==="string"&&/^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/.test(app.version)){
    const parts=app.version.split("-")[0].split(".").map(BigInt),floor=[1n,3n,0n];let comparison=0;
    if(parts.some(value=>value>18446744073709551615n))errors.push("maintenance version cannot be safely compared");
    for(let i=0;i<Math.max(parts.length,floor.length);i++){const a=parts[i]??0n,b=floor[i]??0n;if(a!==b){comparison=a>b?1:-1;break;}}
    if(comparison>=0&&(!["1.3.0","1.3.1"].includes(app.version)||!Array.isArray(requirements)||!requirements.includes(maintenance)))errors.push("maintenance1.3 needs exact version and independent authorization/original-native-receipt handler");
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
  const geoPresent=Object.hasOwn(app,"geo_data_channel"),geoRequired=Array.isArray(requirements)&&requirements.includes(geography);
  if(geoPresent||geoRequired||app.id==="website-statistics-v2"&&app.version==="2.6.0"){
    const channel=app.geo_data_channel;
    if(app.id!=="website-statistics-v2"||app.version!=="2.6.0"||app.delivery?.provider!=="panel-module"||app.delivery?.target!==app.id||!geoRequired||!channel||typeof channel!=="object"||Array.isArray(channel)||Object.keys(channel).sort().join(",")!=="format,id"||channel.id!=="dbip-city-lite-v1"||channel.format!==1)errors.push("geography requires exact2.6 with bounded-reader ABI and fixed signed data channel; no URLs, keys or scripts");
  }
  if (!Array.isArray(app.compatibility?.os) || !app.compatibility.os.length) errors.push("missing compatible os");
  if (!Array.isArray(app.compatibility?.architectures) || !app.compatibility.architectures.length) errors.push("missing architectures");
  if (typeof app.uninstall?.preserve_data !== "boolean" || typeof app.uninstall?.reference_check !== "boolean") errors.push("invalid uninstall policy");
  if (app.delivery?.provider === "compose" && !app.delivery.image) errors.push("compose package needs an image");
  const finalLegacyPHP = legacyPHPFinalIdentity || Array.from(legacyPHPFinalPackages.values()).some(
    ({ target, image }) => app.delivery?.target === target || app.delivery?.image === image) ||
    (Array.isArray(requirements) && requirements.includes(legacyPHPFilesSyncFeature));
  if (finalLegacyPHP && !legacyPHPFinalPackage) {
    errors.push("Final legacy PHP compatibility package requires exact app identity");
  } else if (finalLegacyPHP) {
    const { version, target, image } = legacyPHPFinalPackage;
    const expected = {
      version, category: "deployment", stage: "ready", risk: "eol",
      delivery: { provider: "compose", target, image, manage_route: "docker", isolation: "legacy-container" },
      compatibility: {
        os: ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"],
        architectures: ["amd64", "arm64"],
      },
      health: { probe: "http", target: "/.__cloudstack_health" },
      uninstall: { preserve_data: true, reference_check: true },
      required_panel_features: [legacyPHPFilesSyncFeature],
    };
    for (const [key, value] of Object.entries(expected)) {
      if (canonical(app[key]) !== canonical(value)) errors.push("Final legacy PHP compatibility package requires exact " + key);
    }
  } else if (app.risk === "eol") {
    const delivery = app.delivery;
    if (delivery?.provider !== "compose" || delivery?.isolation !== "legacy-container" ||
        !/^php-legacy-(52|53|54|55|56|70|71|72|73|74|80|81)$/.test(delivery?.target || "") ||
        !/^devilbox\/php-fpm:[0-9.]+-mods@sha256:[a-f0-9]{64}$/.test(delivery?.image || "")) {
      errors.push("EOL PHP requires the fixed isolated container contract");
    }
  }
  if (Object.hasOwn(app, "rule_data_channel")) {
    const channel = app.rule_data_channel;
    if (app.id !== "network-threat-detection" || app.delivery?.provider !== "panel-module" || app.delivery?.target !== app.id || Object.hasOwn(app, "rule_feeds") || !channel || typeof channel !== "object" || Array.isArray(channel) || Object.keys(channel).sort().join(",") !== "engine,format,id" || channel.id !== "et-open-web-bsd-v1" || channel.format !== 1 || channel.engine !== "suricata-8.0") errors.push("rule data channel requires the fixed passive IDS ABI without URLs, scripts or inline feeds");
  }
  return errors;
}
