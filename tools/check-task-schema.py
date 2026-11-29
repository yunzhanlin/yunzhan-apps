#!/usr/bin/env python3
"""Independent Draft2020 validation of current40 and exact Task/Daily identities."""
import copy
import json
from pathlib import Path
from jsonschema import Draft202012Validator

root = Path(__file__).resolve().parents[1]
schema = json.loads((root/'schema/current-app.schema.json').read_bytes())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
apps = json.loads((root/'registry/apps.json').read_bytes())['apps']
assert len(apps) == 40 and len({a['id'] for a in apps}) == 40
positive = [(a['id'], a) for a in apps]
for ident, version in [('task-manager', '1.2.1'), ('daily-report', '1.4.0')]:
    positive.append((ident+'-original-'+version, json.loads((root/'dist/apps'/ident/version/'manifest.json').read_bytes())))
daily = next(a for a in apps if a['id'] == 'daily-report')
schedule = copy.deepcopy(daily)
schedule.update(version='1.4.1', required_panel_features=['daily-report-schedule-v1'])
positive.append(('exact-Daily141-schema-model', schedule))
base = next(a for a in apps if a['id'] == 'task-manager')
negative = []
for key in ['id', 'version', 'delivery.target', 'delivery.provider', 'delivery.manage_route', 'health.target', 'health.probe']:
    a = copy.deepcopy(base)
    target = a
    parts = key.split('.')
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = 'other'
    negative.append(('Task-'+key, a))
for features in [None, [], ['task-openssh-inventory-v1']*2, ['task-host-inventory-v1'], ['task-sysv-startup-v1'], ['task-openssh-inventory-v1', 'daily-report-schedule-v1']]:
    a = copy.deepcopy(base)
    if features is None:
        del a['required_panel_features']
    else:
        a['required_panel_features'] = features
    negative.append(('Task-invalid-capability-'+str(len(negative)), a))
for other in apps:
    if other['id'] == 'task-manager':
        continue
    a = copy.deepcopy(other)
    a['required_panel_features'] = ['task-openssh-inventory-v1']
    negative.append(('borrowed-Task-'+a['id'], a))
for features in [None, [], ['daily-report-schedule-v1'], ['daily-report-outbound-workspace-v1'], list(reversed(daily['required_panel_features'])), ['daily-report-schedule-v1']*2]:
    a = copy.deepcopy(daily)
    if features is None:
        del a['required_panel_features']
    else:
        a['required_panel_features'] = features
    negative.append(('Daily-invalid-capability-'+str(len(negative)), a))
for key, value in [('version', '1.4.3'), ('id', 'other'), ('delivery.target', 'other'), ('delivery.manage_route', 'settings')]:
    a = copy.deepcopy(daily)
    target = a
    parts = key.split('.')
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    negative.append(('Daily-invalid-'+key, a))
assert len(positive) == 43 and len(negative) == 62
failures = []
for name, app in positive:
    errors = list(validator.iter_errors(app))
    if errors:
        failures.append({'case': name, 'expected_valid': True, 'errors': [e.message for e in errors][:2]})
for name, app in negative:
    if not list(validator.iter_errors(app)):
        failures.append({'case': name, 'expected_valid': False})
print(json.dumps({'independent_Draft202012': True, 'valid': len(positive), 'invalid_refused': len(negative), 'failures': failures, 'installation_acceptance': False}))
raise SystemExit(bool(failures))
