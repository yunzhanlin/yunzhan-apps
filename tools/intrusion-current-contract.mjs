import {canonical, validateManifest as historicalValidate} from './lib.mjs';

const intrusionID = 'anti-intrusion';
const journal = 'intrusion-preserving-journal-v2';
const ubuntu = 'intrusion-upstream0112-v1';
const debian = 'intrusion-debian12-v1';
const ubuntuLTS = 'intrusion-ubuntu26-v1';
const features = [journal, ubuntu, debian];
const operatingSystems = ['debian-12', 'debian-13', 'ubuntu-22.04', 'ubuntu-24.04'];
const architectures = ['amd64', 'arm64'];
const releases = new Map([
  ['1.1.2', {features, os: operatingSystems}],
  ['1.1.3', {features: [...features, ubuntuLTS], os: [...operatingSystems, 'ubuntu-26.04']}],
]);
const fixedObjects = {
  delivery: {provider: 'panel-module', target: 'intrusion-prevention', manage_route: 'security'},
  health: {probe: 'panel-api', target: '/api/software'},
  uninstall: {preserve_data: true, reference_check: true},
};
const allowedFields = new Set([
  'schema_version', 'id', 'name', 'category', 'version', 'summary', 'stage', 'risk',
  'delivery', 'compatibility', 'capabilities', 'health', 'uninstall', 'required_panel_features',
]);
const equals = (left, right) => Array.isArray(left) &&
  left.length === right.length && left.every((value, index) => value === right[index]);

export function intrusionCurrentErrors(app) {
  const asksForCurrentHandler = Array.isArray(app.required_panel_features) &&
    app.required_panel_features.some(feature => [ubuntu, debian, ubuntuLTS].includes(feature));
  const release = releases.get(app.version);
  if (!asksForCurrentHandler && !(app.id === intrusionID && release)) return null;

  const errors = historicalValidate({...app, version: '1.1.0', required_panel_features: [journal]});
  if (app.id !== intrusionID || !release || app.stage !== 'ready' ||
      app.risk !== 'privileged' || app.category !== 'professional' ||
      !equals(app.required_panel_features, release.features) ||
      canonical(app.compatibility) !== canonical({os: release.os, architectures}) ||
      Object.keys(app).some(key => !allowedFields.has(key)) ||
      Object.entries(fixedObjects).some(([key, value]) => canonical(app[key]) !== canonical(value))) {
    errors.push('Intrusion requires its reviewed version, delivery, compatibility and ordered panel handlers');
  }
  return errors;
}
