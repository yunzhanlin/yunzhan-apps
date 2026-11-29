from pathlib import Path
import copy,hashlib,json
from jsonschema import Draft202012Validator
root=Path(__file__).resolve().parent.parent
current=Draft202012Validator(json.loads((root/'schema/current-app.schema.json').read_bytes()))
old=Draft202012Validator(json.loads((root/'registry/reviewed-catalogs/before-FTP9-candidate-20261130/schema/current-app.schema.json').read_bytes()))
catalog=json.loads((root/'candidate/dist/catalog-v1.json').read_bytes());assert len(catalog['apps'])==40
for item in catalog['apps']:
 raw=(root/'candidate/dist/apps'/item['id']/item['version']/'manifest.json').read_bytes();assert hashlib.sha256(raw).hexdigest()==item['sha256'];current.validate(json.loads(raw))
app=json.loads((root/'candidate/dist/apps/pure-ftpd/1.0.54-compat9/manifest.json').read_bytes());prior=json.loads((root/'candidate/dist/apps/pure-ftpd/1.0.54-compat8/manifest.json').read_bytes());old.validate(prior)
cases=[]
for field in ['id','version','delivery','required_panel_features','health']:
 v=copy.deepcopy(app);del v[field];cases.append(v)
for field,value in [('id','foreign'),('version','1.0.54-compat10'),('required_panel_features',[]),('required_panel_features',['pure-ftpd-transfer-history-v1']),('required_panel_features',list(reversed(app['required_panel_features'])))]:
 v=copy.deepcopy(app);v[field]=value;cases.append(v)
for field,value in [('provider','runtime'),('target','foreign'),('manage_route','terminal')]:
 v=copy.deepcopy(app);v['delivery'][field]=value;cases.append(v)
v=copy.deepcopy(app);v['extra']=True;cases.append(v)
for v in cases:assert list(current.iter_errors(v)),v
assert len(cases)==14
print(json.dumps({'candidate40_and_originalFTP8_valid':41,'newFTP9_negative_cases':14,'skips':0,'actual_installation_claim':False}))
