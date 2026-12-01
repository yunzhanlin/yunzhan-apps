"""Validate the exact signed legacy PHP compatibility packages with Draft 2020-12."""
from copy import deepcopy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

root = Path(__file__).resolve().parents[1]
schema = json.loads((root / "schema/current-app.schema.json").read_bytes())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
apps = {app["id"]: app for app in json.loads((root / "registry/apps.json").read_bytes())["apps"]}
verified = 0
rejected = 0

for ident, version in (("php-81", "8.1.34-compat2"), ("php-80", "8.0.30-compat2")):
    if apps[ident]["version"] != version:
        continue
    manifest = json.loads((root / "dist/apps" / ident / version / "manifest.json").read_bytes())
    assert manifest == apps[ident]
    validator.validate(manifest)
    verified += 1
    for path, value in (
        ("id", "php-85"),
        ("version", version + "-preview"),
        ("delivery.provider", "runtime"),
        ("delivery.target", "php-legacy-80"),
        ("delivery.image", "php:8"),
        ("delivery.manage_route", "app-modules"),
        ("delivery.isolation", "container"),
        ("health.target", "/"),
        ("uninstall.preserve_data", False),
        ("compatibility.architectures", ["amd64"]),
        ("required_panel_features", []),
        ("required_panel_features", ["legacy-php-files-sync-v1", "php-bounded-native-build-v1"]),
    ):
        altered = deepcopy(manifest)
        section = altered
        *parents, key = path.split(".")
        for parent in parents:
            section = section[parent]
        section[key] = value
        assert not validator.is_valid(altered), (ident, path)
        rejected += 1
    missing = deepcopy(manifest)
    del missing["required_panel_features"]
    assert not validator.is_valid(missing), ident
    rejected += 1
    borrowed = deepcopy(apps["apache"])
    borrowed["required_panel_features"] = manifest["required_panel_features"]
    assert not validator.is_valid(borrowed), ident
    rejected += 1

assert verified in (1, 2)
print(f"{verified} exact signed legacy PHP packages validated; {rejected} malformed or foreign packages refused")
