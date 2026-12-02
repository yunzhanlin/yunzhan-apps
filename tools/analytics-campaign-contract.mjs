import { validateManifest } from './lib.mjs';

const appID = 'website-analytics';
export const analyticsCampaignVersion = '2.4.7';
export const analyticsCampaignFeature = 'website-analytics-campaign-attribution-v1';
export const analyticsExclusionsVersion = '2.4.8';
export const analyticsExclusionsFeature = 'website-analytics-collection-exclusions-v1';
export const analyticsAdvertisingVersion = '2.4.9';
export const analyticsAdvertisingFeature = 'website-analytics-advertising-v1';
export const analyticsSavedFunnelsVersion = '2.4.10';
export const analyticsSavedFunnelsFeature = 'website-analytics-saved-funnels-v1';
export const analyticsDashboardVersion = '2.4.11';
export const analyticsDashboardFeature = 'website-analytics-dashboard-v1';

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
  const requirements = [analyticsCampaignFeature, analyticsExclusionsFeature, analyticsAdvertisingFeature, analyticsSavedFunnelsFeature, analyticsDashboardFeature];
  const mentionsFeature = Array.isArray(supplied) && requirements.some(feature => supplied.includes(feature));
  const requested = [analyticsCampaignVersion, analyticsExclusionsVersion, analyticsAdvertisingVersion, analyticsSavedFunnelsVersion, analyticsDashboardVersion].includes(app.version);
  if (!mentionsFeature && !(app.id === appID && requested)) return null;

  const expected = [...prior, analyticsCampaignFeature];
  if (app.version !== analyticsCampaignVersion) expected.push(analyticsExclusionsFeature);
  const savedFunnels = app.version === analyticsSavedFunnelsVersion || app.version === analyticsDashboardVersion;
  if (app.version === analyticsAdvertisingVersion || savedFunnels) expected.push(analyticsAdvertisingFeature);
  if (savedFunnels) expected.push(analyticsSavedFunnelsFeature);
  if (app.version === analyticsDashboardVersion) expected.push(analyticsDashboardFeature);
  const errors = validateManifest({ ...app, version: '2.4.6', required_panel_features: prior });
  if (app.id !== appID || !requested || app.delivery?.provider !== 'panel-module' ||
      app.delivery?.target !== appID || app.delivery?.manage_route !== 'app-modules' ||
      !Array.isArray(supplied) || JSON.stringify(supplied) !== JSON.stringify(expected)) {
    errors.push('analytics capabilities require their exact reviewed Website Analytics package');
  }
  return errors;
}
