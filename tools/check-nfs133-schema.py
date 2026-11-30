from pathlib import Path
import copy,json,hashlib
from jsonschema import Draft202012Validator
root=Path(__file__).resolve().parent.parent
current=Draft202012Validator(json.loads((root/'schema/current-app.schema.json').read_bytes()))
Draft202012Validator.check_schema(current.schema)
app=json.loads((root/'applications/nfs-manager/1.3.3/manifest.json').read_bytes());current.validate(app)
old_raw=(root/'registry/reviewed-catalogs/before-NFS133-candidate-20261130'/'schema/current-app.schema.json').read_bytes();assert hashlib.sha256(old_raw).hexdigest()=='53dabbf2889722ff27021b54b616cd0e4e0183e9963305dcc215c1aeab4738d6'
old=Draft202012Validator(json.loads(old_raw));old.validate(json.loads((root/'registry/reviewed-catalogs/before-NFS133-candidate-20261130'/'candidate/dist/apps/nfs-manager/1.3.2/manifest.json').read_bytes()))
negative=[]
for field in ['id','version','delivery','health','uninstall','required_panel_features']:
 x=copy.deepcopy(app);del x[field];negative.append(x)
for field,value in [('id','other-app'),('version','1.3.4'),('version','1.3.2'),('version','1.3.3-compat1'),('stage','preview'),('category','runtime'),('risk','maintained'),('required_panel_features',[]),('required_panel_features',['nfs-site-archive-preflight-v1']),('required_panel_features',list(reversed(app['required_panel_features']))),('required_panel_features',app['required_panel_features']+['unknown'])]:
 x=copy.deepcopy(app);x[field]=value;negative.append(x)
for field,value in [('provider','runtime'),('target','foreign'),('manage_route','terminal')]:
 x=copy.deepcopy(app);x['delivery'][field]=value;negative.append(x)
for field,value in [('probe','binary'),('target','/api/foreign')]:
 x=copy.deepcopy(app);x['health'][field]=value;negative.append(x)
for field in ['preserve_data','reference_check']:
 x=copy.deepcopy(app);x['uninstall'][field]=False;negative.append(x)
x=copy.deepcopy(app);x['unreviewed_field']=True;negative.append(x)
x=copy.deepcopy(app);x['compatibility']['architectures']=['arm64'];negative.append(x)
for omitted in app['required_panel_features']:
 x=copy.deepcopy(app);x['required_panel_features']=[f for f in app['required_panel_features']if f!=omitted];negative.append(x)
for i,value in enumerate(negative):assert list(current.iter_errors(value)),('NFS schema accepted invalid identity',i,value)
print(json.dumps({'independent_Draft202012':True,'new_and_original_manifests_validated':2,'invalid_new_identity_cases_refused':len(negative),'original_schema_and_manifest_unchanged':True}))
