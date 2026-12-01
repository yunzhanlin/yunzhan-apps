// Fixed application/package metadata contract, not an advisory feed or a
// claim that any existing website process has changed its PHP binary.
export const phpNovemberFeature = 'php-security-20261119-v1';
export const phpSecurityFeature = 'php-security-20261021-v1';
export const phpSecurityBindings = Object.freeze({
  'php-82': Object.freeze({previous:'8.2.33',patched:'8.2.35'}),
  'php-83': Object.freeze({previous:'8.3.33',patched:'8.3.36'}),
  'php-84': Object.freeze({previous:'8.4.25',patched:'8.4.27'}),
  'php-85': Object.freeze({previous:'8.5.10',patched:'8.5.12'}),
});
const novemberVersions = Object.freeze({
  'php-82': '8.2.36',
  'php-83': '8.3.37',
  'php-84': '8.4.28',
  'php-85': '8.5.13',
});

export function exactPHPNovemberPackage(app) {
  const version = Object.hasOwn(novemberVersions, app.id) ? novemberVersions[app.id] : undefined;
  const features = app.required_panel_features;
  return Boolean(
    version && app.version === version + '-compat1' &&
    app.delivery?.provider === 'runtime' && app.delivery?.target === 'php-' + version &&
    app.delivery?.manage_route === 'runtimes' &&
    Array.isArray(features) && features.length === 1 && features[0] === phpNovemberFeature
  );
}

export function exactPHPSecurityPackage(app) {
  const binding=Object.hasOwn(phpSecurityBindings,app?.id)?phpSecurityBindings[app.id]:null;
  return Boolean(binding&&app.version===binding.patched+'-compat1'&&app.delivery?.provider==='runtime'&&app.delivery?.target==='php-'+binding.patched&&app.delivery?.manage_route==='runtimes'&&Array.isArray(app.required_panel_features)&&app.required_panel_features.length===1&&app.required_panel_features[0]===phpSecurityFeature);
}
export function phpSecurityErrors(app) {
  const version = Object.hasOwn(novemberVersions, app.id) ? novemberVersions[app.id] : undefined;
  const features = app.required_panel_features;
  const novemberTarget = Object.values(novemberVersions).some(value => app.delivery?.target === 'php-' + value);
  if (novemberTarget || version && typeof app.version === 'string' && app.version.split('-')[0] === version ||
      Array.isArray(features) && features.includes(phpNovemberFeature)) {
    return exactPHPNovemberPackage(app) ? [] : ['November PHP packages require the exact reviewed runtime, revision, route and handler'];
  }
  const binding=Object.hasOwn(phpSecurityBindings,app?.id)?phpSecurityBindings[app.id]:null;
  const has=Array.isArray(app.required_panel_features)&&app.required_panel_features.includes(phpSecurityFeature);
  const targetScoped=Object.values(phpSecurityBindings).some(b=>app.delivery?.target==='php-'+b.patched);
  if(!binding&&!has&&!targetScoped)return [];
  if(binding&&[binding.previous,binding.previous+'-compat1'].includes(app.version)&&!Object.hasOwn(app,'required_panel_features')&&app.delivery?.provider==='runtime'&&app.delivery?.target==='php-'+binding.previous&&app.delivery?.manage_route==='runtimes')return [];
  return exactPHPSecurityPackage(app)?[]:['PHP security packages require one of four exact reviewed versions, matching native target and their single compiled admission feature; legacy packages are immutable, not implicitly patched'];
}
