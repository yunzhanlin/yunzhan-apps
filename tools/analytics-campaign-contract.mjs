import { validateManifest } from './lib.mjs';

const appID = 'website-analytics';
export const analyticsCampaignVersion = '2.4.7';
export const analyticsCampaignFeature = 'website-analytics-campaign-attribution-v1';

const prior = [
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

export function analyticsCampaignErrors(app) {
  const supplied = app.required_panel_features;
  const mentionsFeature = Array.isArray(supplied) && supplied.includes(analyticsCampaignFeature);
  if (!mentionsFeature && !(app.id === appID && app.version === analyticsCampaignVersion)) return null;

  const expected = [...prior, analyticsCampaignFeature];
  const errors = validateManifest({ ...app, version: '2.4.6', required_panel_features: prior });
  if (app.id !== appID || app.version !== analyticsCampaignVersion || app.delivery?.provider !== 'panel-module' ||
      app.delivery?.target !== appID || app.delivery?.manage_route !== 'app-modules' ||
      !Array.isArray(supplied) || JSON.stringify(supplied) !== JSON.stringify(expected)) {
    errors.push('campaign attribution requires the exact reviewed Website Analytics 2.4.7 package');
  }
  return errors;
}

