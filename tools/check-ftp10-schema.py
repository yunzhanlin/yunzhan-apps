from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from jsonschema import Draft202012Validator

root = Path(__file__).resolve().parents[1]
schema = json.loads((root / 'schema/current-app.schema.json').read_bytes())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
catalogue = json.loads((root / 'candidate/dist/catalog-v1.json').read_bytes())
assert len(catalogue['apps']) == len({a['id'] for a in catalogue['apps']}) == 40
for item in catalogue['apps']:
    path = root / 'candidate/dist/apps' / item['id'] / item['version'] / 'manifest.json'
    payload = path.read_bytes()
    assert sha256(payload).hexdigest() == item['sha256']
    validator.validate(json.loads(payload))
manifest = json.loads((root / 'applications/pure-ftpd/1.0.54-compat10/manifest.json').read_bytes())
assert len(manifest['capabilities']) == 12
assert manifest['required_panel_features'] == ['pure-ftpd-transfer-history-v1', 'pure-ftpd-confined-build-v1', 'pure-ftpd-account-workspace-v1']
validator.validate(manifest)
previous = Draft202012Validator(json.loads((root / 'registry/reviewed-catalogs/before-FTP10-candidate-20261130/schema/current-app.schema.json').read_bytes()))
old = root / 'candidate/dist/apps/pure-ftpd/1.0.54-compat9/manifest.json'
previous.validate(json.loads(old.read_bytes()))
invalid = []
for missing in range(3):
    case = deepcopy(manifest)
    del case['required_panel_features'][missing]
    invalid.append(case)
case = deepcopy(manifest)
case['required_panel_features'].reverse()
invalid.append(case)
for field, value in [('id', 'foreign'), ('version', '1.0.54-compat11'), ('capabilities', ['label'] * 13)]:
    case = deepcopy(manifest)
    case[field] = value
    invalid.append(case)
for outer, inner, value in [('delivery', 'provider', 'runtime'), ('delivery', 'target', 'nginx'),
    ('delivery', 'manage_route', 'security'), ('health', 'target', '/api/elsewhere')]:
    case = deepcopy(manifest)
    case[outer][inner] = value
    invalid.append(case)
assert all(not validator.is_valid(case) for case in invalid)
print(json.dumps({'current_catalogue_manifests_verified': 40, 'ftp9_original_schema_verified': True,
    'ftp10_invalid_contract_cases_refused': len(invalid)}))
