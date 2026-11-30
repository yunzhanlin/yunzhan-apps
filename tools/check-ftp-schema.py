"""Independent Draft202012 check; this does not claim installed FTP acceptance."""
from pathlib import Path
import copy
import json
from jsonschema import Draft202012Validator
root=Path(__file__).resolve().parents[1]
schema=json.loads((root/'registry/reviewed-catalogs/before-FTP11-stable-20261130/schema/current-app.schema.json').read_bytes())
Draft202012Validator.check_schema(schema)
validator=Draft202012Validator(schema)
apps=json.loads((root/'registry/reviewed-catalogs/before-FTP11-stable-20261130/registry/apps.json').read_bytes())['apps']
historical=[json.loads(p.read_bytes())for p in(root/'dist/apps/pure-ftpd').glob('*/manifest.json')if p.parent.name not in ('1.0.54-compat9','1.0.54-compat11')]
assert len(apps)==40 and len(historical)==8
features=['pure-ftpd-transfer-history-v1','pure-ftpd-confined-build-v1']
ftp=copy.deepcopy(next(a for a in apps if a['id']=='pure-ftpd'))
assert ftp['version']in ['1.0.54-compat6','1.0.54-compat9']
ftp.update(version='1.0.54-compat9',required_panel_features=features)
positive=apps+historical+[ftp]
for a in positive:
 errors=list(validator.iter_errors(a))
 assert not errors,(a['id'],a['version'],[e.message for e in errors][:2])
negative=[]
for key in ['required_panel_features','health','delivery']:
 a=copy.deepcopy(ftp);a.pop(key);negative.append((key,a))
for value in [[],None,'pure-ftpd-confined-build-v1',list(reversed(features)),features[:1],features[1:],features*2,features+['unknown-v1']]:
 a=copy.deepcopy(ftp);a['required_panel_features']=value;negative.append(('invalid_features',a))
for key,value in [('id','foreign'),('version','1.0.54-compat6'),('version','1.0.54-compat10'),('version','1.0.54-compat9-alias'),('accepted',True)]:
 a=copy.deepcopy(ftp);a[key]=value;negative.append((key,a))
for group,key,value in [('delivery','provider','runtime'),('delivery','target','other'),('delivery','manage_route','security'),('health','probe','binary'),('health','target','/api/other')]:
 a=copy.deepcopy(ftp);a[group][key]=value;negative.append((group+'.'+key,a))
for group,key in [('delivery','manage_route'),('health','target')]:
 a=copy.deepcopy(ftp);a[group].pop(key);negative.append(('missing_nested',a))
a=copy.deepcopy(ftp);a['capabilities']=['x']*13;negative.append(('too_many_capabilities',a))
a=copy.deepcopy(ftp);a['version']='1.0.54-compat10';a.pop('required_panel_features');negative.append(('future_without_feature',a))
assert len(positive)==49 and len(negative)==25
for name,a in negative:assert not validator.is_valid(a),name
print(json.dumps({'current40_valid':40,'historical_FTP_valid':8,'reviewed_FTP9_contract_valid':True,'positive':49,'negative':25,'skipped':0,'installed_acceptance_claim':False}))
