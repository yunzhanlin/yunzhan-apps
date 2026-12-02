import {validateManifest as historicalValidate} from './lib.mjs';
export const dailyScheduleFeature='daily-report-schedule-v1';
export const dailyWorkspaceFeature='daily-report-outbound-workspace-v1';
export const dailyArchiveDateFeature='daily-report-archive-date-range-v1';
const workspaceFeatures=[dailyScheduleFeature,dailyWorkspaceFeature];
const archiveFeatures=[...workspaceFeatures,dailyArchiveDateFeature];
export const dailyHeadingFeature='daily-report-heading-v1';
const headingFeatures=[...archiveFeatures,dailyHeadingFeature];
const historicalVersions=new Set(['1.0','1.0-compat1','1.1.0','1.2.0','1.3.0','1.4.0']);
export function dailyReportErrors(app){
 const requested=Array.isArray(app?.required_panel_features)&&app.required_panel_features.some(x=>headingFeatures.includes(x));
 const newer=app?.id==='daily-report'&&!historicalVersions.has(app.version);
 if(!requested&&!newer)return null;
 const {required_panel_features,...base}=app;
 const errors=historicalValidate(base);
 const allowed=new Set(['schema_version','id','name','category','version','summary','stage','risk','delivery','compatibility','capabilities','health','uninstall','required_panel_features']);
 if(Object.keys(app).some(k=>!allowed.has(k)))errors.push('unknown Daily manifest field');
 const expected=app.version==='1.4.1'?[dailyScheduleFeature]:app.version==='1.4.2'?workspaceFeatures:app.version==='1.4.3'?archiveFeatures:app.version==='1.4.4'?headingFeatures:null;
 if(app.id!=='daily-report'||!expected||app.delivery?.provider!=='panel-module'||app.delivery?.target!=='daily-report'||app.delivery?.manage_route!=='app-modules'||!Array.isArray(required_panel_features)||required_panel_features.length!==expected.length||expected.some((x,i)=>required_panel_features[i]!==x))errors.push('Daily revision requires its exact module target, route, schedule and compiled outbound workspace');
 return errors;
}
