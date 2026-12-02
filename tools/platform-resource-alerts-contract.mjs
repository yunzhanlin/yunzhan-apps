import { canonical, validateManifest } from './lib.mjs';

const resourceAlerts = 'platform-resource-alerts-v1';
const loadAlerts = 'platform-load-alerts-v2';
const swapAlerts = 'platform-swap-alerts-v1';
const previousFeatures = ['platform-maintenance-v1', 'platform-maintenance-fleet-check-v1'];

export function platformResourceAlertsErrors(app) {
  const features = app.required_panel_features;
  const recognized = app.id === 'platform-ops' && ['1.3.2', '1.3.4', '1.3.5'].includes(app.version);
  if (!recognized && !(Array.isArray(features) &&
      (features.includes(resourceAlerts) || features.includes(loadAlerts) || features.includes(swapAlerts)))) return null;
  const errors = validateManifest({ ...app, version: '1.3.1', required_panel_features: previousFeatures });
  const expected = [...previousFeatures, resourceAlerts];
  if (['1.3.4', '1.3.5'].includes(app.version)) expected.push(loadAlerts);
  if (app.version === '1.3.5') expected.push(swapAlerts);
  if (!recognized || canonical(features) !== canonical(expected)) {
    errors.push('platform alerts require a fixed package version and all corresponding compiled handlers');
  }
  return errors;
}
