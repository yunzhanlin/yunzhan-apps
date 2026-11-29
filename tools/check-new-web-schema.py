from pathlib import Path
import copy
import hashlib
import json
from jsonschema import Draft202012Validator

root = Path(__file__).resolve().parent.parent
current = Draft202012Validator(json.loads((root / 'schema/current-app.schema.json').read_bytes()))
legacy_raw = (root / 'registry/reviewed-catalogs/before-daily142-redis3-candidate20261129/schema/current-app.schema.json').read_bytes()
assert hashlib.sha256(legacy_raw).hexdigest() == '7ebbcd3c8db840517a202fc726a53fa2cf928e9fc57a12053f474eed326bacb2'
legacy = Draft202012Validator(json.loads(legacy_raw))
positive, negative = 0, 0
for app_id, version, old_version in [('daily-report', '1.4.2', '1.4.1'), ('redis', '8.2.11-compat3', '8.2.11-compat1')]:
    app = json.loads((root / 'candidate/dist/apps' / app_id / version / 'manifest.json').read_bytes())
    current.validate(app)
    original = json.loads((root / 'candidate/dist/apps' / app_id / old_version / 'manifest.json').read_bytes())
    legacy.validate(original)
    positive += 2
    cases = []
    for field in ['id', 'version', 'delivery', 'required_panel_features']:
        value = copy.deepcopy(app)
        del value[field]
        cases.append(value)
    for field, value in [('id', 'foreign-app'), ('version', '999.0.0'), ('required_panel_features', []), ('required_panel_features', ['unknown-handler'])]:
        changed = copy.deepcopy(app)
        changed[field] = value
        cases.append(changed)
    for field, value in [('provider', 'docker'), ('target', 'foreign-target'), ('manage_route', 'terminal')]:
        changed = copy.deepcopy(app)
        changed['delivery'][field] = value
        cases.append(changed)
    changed = copy.deepcopy(app)
    changed['required_panel_features'].append('unknown-handler')
    cases.append(changed)
    changed = copy.deepcopy(app)
    changed['unreviewed_field'] = True
    cases.append(changed)
    if app_id == 'daily-report':
        changed = copy.deepcopy(app)
        changed['required_panel_features'].reverse()
        cases.append(changed)
        changed = copy.deepcopy(app)
        changed['required_panel_features'].pop()
        cases.append(changed)
    for value in cases:
        assert list(current.iter_errors(value)), value
        negative += 1
assert positive == 4 and negative == 28
print(json.dumps({'independent_Draft202012': True, 'new_and_original_versions': positive, 'invalid_new_identity_cases_refused': negative, 'historical_schema_unchanged': True}))
# The same independent validator also checks the subsequently published FTP9.
import runpy
runpy.run_path(str(root / 'tools/check-ftp-candidate-schema.py'), run_name='__main__')
