import { canonical, validateManifest } from './lib.mjs';

const resourceAlerts = 'platform-resource-alerts-v1';
const loadAlerts = 'platform-load-alerts-v1';
const previousFeatures = ['platform-maintenance-v1', 'platform-maintenance-fleet-check-v1'];

export function platformResourceAlertsErrors(app) {
  const features = app.required_panel_features;
  const recognized = app.id === 'platform-ops' && ['1.3.2', '1.3.3'].includes(app.version);
  if (!recognized && !(Array.isArray(features) &&
      (features.includes(resourceAlerts) || features.includes(loadAlerts)))) return null;
  const errors = validateManifest({ ...app, version: '1.3.1', required_panel_features: previousFeatures });
  const expected = [...previousFeatures, resourceAlerts];
  if (app.version === '1.3.3') expected.push(loadAlerts);
  if (!recognized || canonical(features) !== canonical(expected)) {
    errors.push('platform alerts require a fixed package version and all corresponding compiled handlers');
  }
  return errors;
}
