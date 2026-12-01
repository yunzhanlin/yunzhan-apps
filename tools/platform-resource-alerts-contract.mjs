import { canonical, validateManifest } from './lib.mjs';

const resourceAlerts = 'platform-resource-alerts-v1';
const previousFeatures = ['platform-maintenance-v1', 'platform-maintenance-fleet-check-v1'];

export function platformResourceAlertsErrors(app) {
  const features = app.required_panel_features;
  if (!(app.id === 'platform-ops' && app.version === '1.3.2') &&
      !(Array.isArray(features) && features.includes(resourceAlerts))) return null;
  const errors = validateManifest({ ...app, version: '1.3.1', required_panel_features: previousFeatures });
  if (app.id !== 'platform-ops' || app.version !== '1.3.2' ||
      canonical(features) !== canonical([...previousFeatures, resourceAlerts])) {
    errors.push('platform resource alerts require the exact 1.3.2 identity and all three compiled handlers');
  }
  return errors;
}
