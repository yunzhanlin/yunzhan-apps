#!/usr/bin/env python3
"""Independent real Draft2020 validator for the current and historical Disk Analysis packages."""
import copy,json
from pathlib import Path
from jsonschema import Draft202012Validator
root=Path(__file__).resolve().parents[1]
schema=json.loads((root/'schema/current-app.schema.json').read_bytes());Draft202012Validator.check_schema(schema);validator=Draft202012Validator(schema)
apps=json.loads((root/'registry/apps.json').read_bytes())['apps'];assert len(apps)==40
base=next(a for a in apps if a['id']=='disk-analysis');assert base['version']=='1.4.2'
assert base==json.loads((root/'dist/apps/disk-analysis/1.4.2/manifest.json').read_bytes())
positive=[(a['id'],a)for a in apps]
for version in ['1.3.0','1.4.0','1.4.1']:
 positive.append(('original-Disk'+version,json.loads((root/'dist/apps/disk-analysis'/version/'manifest.json').read_bytes())))
old=copy.deepcopy(positive[-1][1]);old['version']='1.4.2'
negative=[('1.4.1-as-1.4.2',old)]
for key,value in [('id','other'),('version','1.4.3'),('version','1.4.1'),('version','1.4.1-compat1'),('delivery.target','other'),('delivery.provider','runtime'),('delivery.manage_route','settings'),('health.target','/api/other'),('health.probe','binary')]:
 a=copy.deepcopy(base);target=a;parts=key.split('.')
 for part in parts[:-1]:target=target[part]
 target[parts[-1]]=value;negative.append((key+'='+value,a))
f=base['required_panel_features']
for features in [None,[],f[:2],f[:3],f[1:],list(reversed(f)),f+[f[2]],f+['unknown-v1']]:
 a=copy.deepcopy(base)
 if features is None:del a['required_panel_features']
 else:a['required_panel_features']=features
 negative.append(('invalid-capabilities-'+str(len(negative)),a))
for other in apps:
 if other['id']=='disk-analysis':continue
 a=copy.deepcopy(other);a['required_panel_features']=[f[2]];negative.append(('borrowed-'+a['id'],a))
assert len(positive)==43 and len(negative)==57
failures=[]
for name,a in positive:
 errors=list(validator.iter_errors(a))
 if errors:failures.append({'case':name,'expected_valid':True,'errors':[e.message for e in errors][:2]})
for name,a in negative:
 if not list(validator.iter_errors(a)):failures.append({'case':name,'expected_valid':False})
print(json.dumps({'independent_Draft202012':True,'valid':len(positive),'invalid_refused':len(negative),'failures':failures,'installation_acceptance':False}));raise SystemExit(bool(failures))
