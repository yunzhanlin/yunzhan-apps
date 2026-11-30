from copy import deepcopy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

root = Path(__file__).resolve().parents[1]
record = json.loads((root / 'applications/nfs-manager/1.3.4/release.json').read_bytes())
publication = root / 'candidate' if record['application_catalogue_channel'] == 'candidate' else root
schema = json.loads((root / 'schema/current-app.schema.json').read_bytes())
Draft202012Validator.check_schema(schema)
if publication != root:
    assert (publication / 'schema/current-app.schema.json').read_bytes() == (root / 'schema/current-app.schema.json').read_bytes()

validator = Draft202012Validator(schema)
catalog = json.loads((publication / 'dist/catalog-v1.json').read_bytes())
assert len(catalog['apps']) == 40 and len({a['id'] for a in catalog['apps']}) == 40
for app in catalog['apps']:
    path = publication / 'dist/apps' / app['id'] / app['version'] / 'manifest.json'
    validator.validate(json.loads(path.read_bytes()))

manifest = json.loads((publication / 'dist/apps/nfs-manager/1.3.4/manifest.json').read_bytes())
assert len(manifest['required_panel_features']) == 4
cases = []
for key, value in (
    ('id','other'), ('version','1.3.4-preview'), ('unknown',True),
    ('required_panel_features',manifest['required_panel_features'][:-1]),
    ('required_panel_features',list(reversed(manifest['required_panel_features']))),
    ('uninstall',{'preserve_data':False,'reference_check':True}),
):
    candidate = deepcopy(manifest)
    candidate[key] = value
    cases.append(candidate)
for candidate in cases:
    assert not validator.is_valid(candidate), candidate
print('40 current signed package shapes verified; 6 malformed NFS 1.3.4 cases refused')
