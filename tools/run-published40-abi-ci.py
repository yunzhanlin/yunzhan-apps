#!/usr/bin/env python3
"""Native ABI against complete source authenticated by the signed programme.

No SDK production overlay, source-index edit, install or permission change.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
KEY_SHA = '020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f'
REPOSITORY = 'yunzhanlin/yzpanel'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def fetch(url, target, limit):
    assert url.startswith('https://github.com/' + REPOSITORY + '/releases/download/')
    request = urllib.request.Request(url, headers={'User-Agent': 'Yunzhan-published-source-ABI/1'})
    with urllib.request.urlopen(request, timeout=90) as source, target.open('xb') as dest:
        total = 0
        while True:
            block = source.read(min(1048576, limit + 1 - total))
            if not block:
                break
            total += len(block)
            assert total <= limit, 'Release asset exceeds its fixed bound'
            dest.write(block)
    return target.read_bytes()


def members(archive, prefix, maximum, total_limit, *, git_archive=False):
    seen, total = set(), 0
    result = archive.getmembers()
    assert 0 < len(result) <= maximum
    for item in result:
        path = PurePosixPath(item.name)
        assert not path.is_absolute() and '..' not in path.parts and path.parts[0] == prefix
        assert str(path) == item.name.rstrip('/') and item.name not in seen
        assert item.isfile() or item.isdir(), 'Links and special members are refused'
        assert item.mode & ~0o777 == 0 and not item.mode & (0o002 if git_archive else 0o022)
        seen.add(item.name)
        total += item.size
        assert 0 <= item.size <= 128 * 1024 * 1024 and total <= total_limit
    return result


def verify_source(source, index, observer=False):
    expected = {name: value for name, value in index['files'].items() if not name.startswith('web/node_modules/')}
    actual = set()
    for directory, dirs, files in os.walk(source, followlinks=False):
        for name in dirs + files:
            path = Path(directory) / name
            assert not path.is_symlink()
        for name in files:
            path = Path(directory) / name
            relative = path.relative_to(source).as_posix()
            actual.add(relative)
            if relative in expected:
                info = path.stat()
                value = expected[relative]
                assert info.st_nlink == 1 and info.st_size == value['bytes']
                assert info.st_mode & 0o777 == value['mode']
                assert sha(path.read_bytes()) == value['sha256'], relative
    extras = {'SOURCE_INPUTS.json'}
    if observer:
        extras.add('internal/appcatalog/current_active40_external_observer_test.go')
    assert actual == set(expected) | extras, 'Unindexed production source is refused'
    return len(expected)


def verify_november_php_release(registry):
    versions = {
        'php-82': '8.2.36-compat1',
        'php-83': '8.3.37-compat1',
        'php-84': '8.4.28-compat1',
        'php-85': '8.5.13-compat1',
    }
    releases = [app for app in registry['apps'] if versions.get(app['id']) == app['version']]
    if not releases:
        return None
    catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
    signed_entries = {item['id']: item for item in catalogue['apps']}
    result = None
    shared_proof = None
    for item in releases:
        app_id, app_version = item['id'], item['version']
        app_path = Path(app_id) / app_version
        release_root = ROOT / 'applications' / app_path
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == app_id and record['application_version'] == app_version
        assert record['application_catalogue_channel'] == 'stable'
        assert record['required_panel_features'] == ['php-security-20261119-v1']
        assert record['panel_version'] == '0.1.0-dev.769-m808'
        assert record['source_commit'] == 'f415552d3204c47d25d76356b88a00c66e59ec50'
        assert record['source_inputs_sha256'] == '9bbece96362efe879fb6ef1644310eecf0e805303f92e67b152937518f89eb7f'
        assert sha((release_root / 'panel-release-signing.pub').read_bytes()) == KEY_SHA
        entry = signed_entries[app_id]
        manifest = (ROOT / 'dist/apps' / app_path / 'manifest.json').read_bytes()
        assert entry['version'] == app_version and sha(manifest) == record['manifest_sha256'] == entry['sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features']
        if app_id == 'php-84':
            assert record['publisher_source_sha256'] == 'deffc88c60fcfb99f683a9f6689e9c91cf41b7cba50bd5f01a232a98c27f2cd4'
        proof = {key: value for key, value in record.items()
                 if key not in {'application', 'application_version', 'manifest_sha256',
                                'required_panel_features', 'publisher_source_sha256'}}
        if result is None:
            result = (release_root, record)
            shared_proof = proof
        else:
            assert proof == shared_proof
    return result


def main():
    assert len(sys.argv) == 2 and sys.platform == 'linux'
    assert os.environ.get('GITHUB_ACTIONS') == 'true'
    assert os.environ.get('GITHUB_REPOSITORY') == 'yunzhanlin/yunzhan-apps'
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    go = Path(sys.argv[1]).resolve(strict=True)
    assert go.is_file()
    # Retain the original verified731 record. The newer Daily package must
    # be consumed by its independently signed complete732 source, never by
    # rewriting an older release record or adding production overlays.
    registry = json.loads((ROOT / 'registry/apps.json').read_bytes())
    ftp = [item for item in registry['apps'] if item['id'] == 'pure-ftpd']
    assert len(ftp) == 1
    nfs = [item for item in registry['apps'] if item['id'] == 'nfs-manager']
    assert len(nfs) == 1
    monitor = next(item for item in registry['apps'] if item['id'] == 'file-monitor')
    if monitor['version'] == '1.4.2':
        monitor_root = ROOT / 'applications/file-monitor/1.4.2'
        monitor_release = json.loads((monitor_root / 'stable-programme.json').read_bytes())
        assert monitor_release['application'] == 'file-monitor' and monitor_release['application_version'] == monitor['version']
        assert monitor_release['required_panel_features'] == ['file-monitor-policy-workspace-v1']
        assert monitor_release['panel_version'] == '0.1.0-dev.758-m808'
        assert monitor_release['source_inputs_sha256'] == '5dd6bde8c094890af89c77c126ce60e8a43ddbf7a03b26f5a16a656a6af29ae0'
        assert sha((monitor_root / 'manifest.json').read_bytes()) == '445eb64dece26468d6b357a8b9f378f3afcde6331bfae905ca54bf6b30674c04'
    current_versions = {
        'docker-manager': '29.10.1-compat1',
        'website-analytics': '2.4.6',
        'user-manager': '1.3.2',
        'pm2-manager': '7.0.4-compat12',
    }
    current = [item for item in registry['apps'] if current_versions.get(item['id']) == item['version']]
    if current:
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        for app in current:
            app_path = Path(app['id']) / app['version']
            release_root = ROOT / 'applications' / app_path
            record = json.loads((release_root / 'release.json').read_bytes())
            assert record['application'] == app['id'] and record['application_version'] == app['version']
            assert record['panel_version'] == '0.1.0-dev.764-m808'
            assert record['source_commit'] == 'bbef49ec1eadca45f1c30d175d0c9f47150759e9'
            assert record['source_inputs_sha256'] == '26e7b759a238c7b7218a44bf848d745ccffa951633bb229715c81bd2c20551c9'
            entry = next(item for item in catalogue['apps'] if item['id'] == app['id'])
            manifest = ROOT / 'dist/apps' / app_path / 'manifest.json'
            assert sha(manifest.read_bytes()) == record['manifest_sha256'] == entry['sha256']
            assert json.loads(manifest.read_bytes())['required_panel_features'] == record['required_panel_features']
            if app['id'] == 'docker-manager':
                assert record['required_panel_features'] == ['docker-container-metrics-v1', 'docker-engine-29101-v1']
            elif app['id'] == 'pm2-manager':
                assert record['required_panel_features'] == ['pm2-configuration-archive-v1']
                assert sha((release_root / 'manifest.json').read_bytes()) == entry['sha256']
            elif app['id'] == 'user-manager':
                assert record['required_panel_features'] == ['user-access-overview-v1']
                assert sha((release_root / 'manifest.json').read_bytes()) == entry['sha256']
            else:
                assert len(record['required_panel_features']) == 9
                assert sha((release_root / 'manifest.json').read_bytes()) == entry['sha256']
    elif ftp[0]['version'] == '1.0.54-compat11':
        release_root = ROOT / 'applications/pure-ftpd/1.0.54-compat11'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'pure-ftpd' and record['application_version'] == '1.0.54-compat11'
        assert record['required_panel_features'] == ['pure-ftpd-transfer-history-v1', 'pure-ftpd-confined-build-v1', 'pure-ftpd-account-workspace-v1', 'pure-ftpd-server-transfer-capability-v1']
        assert record['panel_version'] == '0.1.0-dev.745-m808'
        assert record['source_inputs_sha256'] == 'bece479f7ec865a0065a2ee135a87b27e44f0e54af2e8f1bbda356c4855efa81'
        assert sha((release_root / 'manifest.json').read_bytes()) == '22ac8bbb72c1c2e7b8e7b87a0f0937705bd97830c55985e6ca7b57903c81096a'
    elif nfs[0]['version'] == '1.3.4':
        release_root = ROOT / 'applications/nfs-manager/1.3.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'nfs-manager' and record['application_version'] == '1.3.4'
        assert record['required_panel_features'] == ['nfs-site-archive-preflight-v1', 'nfs-fixed-service-entry-v1', 'nfs-native-client-config-v1', 'nfs-native-store-update-v1']
        assert record['panel_version'] == '0.1.0-dev.744-m808'
        assert record['source_inputs_sha256'] == '1477392c30568aebe3611a992866f1eaf539520d9460975024d1b16d9bc8324f'
        assert sha((release_root / 'manifest.json').read_bytes()) == '972affddb8f75fd3378740a6ee12a55d0ff0e7cf932c238f2439575084f74ae4'
    elif ftp[0]['version'] == '1.0.54-compat9':
        release_root = ROOT / 'applications/pure-ftpd/1.0.54-compat9'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'pure-ftpd' and record['application_version'] == ftp[0]['version']
        assert record['required_panel_features'] == ['pure-ftpd-transfer-history-v1','pure-ftpd-confined-build-v1']
        assert record['panel_version'] == '0.1.0-dev.738-m808'
        assert record['source_inputs_sha256'] == 'e102d4386df6bab68fb8d66604529380d05ad989185652c56cbbd6dfe1cda6cc'
    else:
        release_root = ROOT / 'applications/daily-report/1.4.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'daily-report' and record['application_version'] == '1.4.2'
        assert record['required_panel_features'] == ['daily-report-schedule-v1','daily-report-outbound-workspace-v1']

    mysql = next(item for item in registry['apps'] if item['id'] == 'mysql')
    if mysql['version'] == '8.4.13.1-compat1':
        mysql_root = ROOT / 'applications/mysql/8.4.13.1-compat1'
        mysql_record = json.loads((mysql_root / 'release.json').read_bytes())
        assert mysql_record['application'] == 'mysql' and mysql_record['application_version'] == mysql['version']
        assert mysql_record['panel_version'] == '0.1.0-dev.764-m808'
        assert mysql_record['source_commit'] == 'bbef49ec1eadca45f1c30d175d0c9f47150759e9'
        assert mysql_record['source_inputs_sha256'] == '26e7b759a238c7b7218a44bf848d745ccffa951633bb229715c81bd2c20551c9'
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in catalogue['apps'] if item['id'] == 'mysql')
        manifest = ROOT / 'dist/apps/mysql/8.4.13.1-compat1/manifest.json'
        assert sha(manifest.read_bytes()) == mysql_record['manifest_sha256'] == entry['sha256']
        assert sha((mysql_root / 'manifest.json').read_bytes()) == entry['sha256']
        assert json.loads(manifest.read_bytes())['delivery']['target'] == 'mysql-8.4.13.1'
        assert mysql_record['required_panel_features'] == []
    load_balance = next(item for item in registry['apps'] if item['id'] == 'load-balance')
    if load_balance['version'] == '1.9.0':
        load_balance_root = ROOT / 'applications/load-balance/1.9.0'
        load_balance_record = json.loads((load_balance_root / 'release.json').read_bytes())
        assert load_balance_record['application'] == load_balance['id'] and load_balance_record['application_version'] == load_balance['version']
        assert load_balance_record['application_catalogue_channel'] == 'stable'
        assert load_balance_record['required_panel_features'] == ['load-balance-stream-controller-v1']
        assert load_balance_record['panel_version'] == '0.1.0-dev.771-m808'
        assert load_balance_record['source_commit'] == '17df4282883ce495b2fccd163cf9ab01d5206ae8'
        assert load_balance_record['source_inputs_sha256'] == '47158ce9ab3eceb6fc1fe7808eec75acc62588ba40cbd99f9106400c8fca5a93'
        manifest = (load_balance_root / 'manifest.json').read_bytes()
        assert sha(manifest) == load_balance_record['manifest_sha256'] == 'a50afd7d2298a6229dcd0dcebdec8fca9684d9d64ee786b62577c8d3ba21038f'
        assert manifest == (ROOT / 'dist/apps/load-balance/1.9.0/manifest.json').read_bytes()
        assert json.loads(manifest)['required_panel_features'] == load_balance_record['required_panel_features']
        catalog = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in catalog['apps'] if item['id'] == load_balance['id'])
        assert entry['version'] == load_balance['version'] and entry['sha256'] == load_balance_record['manifest_sha256']
        assert all(archive['inputs_sha256'] == load_balance_record['source_inputs_sha256'] for archive in load_balance_record['programme_archives'].values())
        assert load_balance_record['complete_source_archive']['inputs_sha256'] == load_balance_record['source_inputs_sha256']
    openlitespeed = next(item for item in registry['apps'] if item['id'] == 'openlitespeed')
    if openlitespeed['version'] == '1.9.4-compat3':
        ols_app_path = Path(openlitespeed['id']) / openlitespeed['version']
        ols_release_root = ROOT / 'applications' / ols_app_path
        ols_record = json.loads((ols_release_root / 'release.json').read_bytes())
        assert ols_record['application'] == openlitespeed['id'] and ols_record['application_version'] == openlitespeed['version']
        assert ols_record['application_catalogue_channel'] == 'stable'
        assert ols_record['panel_version'] == '0.1.0-dev.769-m808'
        assert ols_record['source_commit'] == 'f415552d3204c47d25d76356b88a00c66e59ec50'
        assert ols_record['source_inputs_sha256'] == '9bbece96362efe879fb6ef1644310eecf0e805303f92e67b152937518f89eb7f'
        ols_catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        ols_entry = next(item for item in ols_catalogue['apps'] if item['id'] == openlitespeed['id'])
        ols_manifest = ROOT / 'dist/apps' / ols_app_path / 'manifest.json'
        assert sha(ols_manifest.read_bytes()) == ols_record['manifest_sha256'] == ols_entry['sha256']
        assert json.loads(ols_manifest.read_bytes()).get('required_panel_features', []) == ols_record['required_panel_features'] == []
    phpmyadmin = next(item for item in registry['apps'] if item['id'] == 'phpmyadmin')
    if phpmyadmin['version'] == '5.2.3-compat3':
        pma_app_path = Path(phpmyadmin['id']) / phpmyadmin['version']
        pma_release_root = ROOT / 'applications' / pma_app_path
        pma_record = json.loads((pma_release_root / 'release.json').read_bytes())
        assert pma_record['application'] == phpmyadmin['id'] and pma_record['application_version'] == phpmyadmin['version']
        assert pma_record['application_catalogue_channel'] == 'stable'
        assert pma_record['panel_version'] == '0.1.0-dev.769-m808'
        assert pma_record['source_commit'] == 'f415552d3204c47d25d76356b88a00c66e59ec50'
        assert pma_record['source_inputs_sha256'] == '9bbece96362efe879fb6ef1644310eecf0e805303f92e67b152937518f89eb7f'
        pma_catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        pma_entry = next(item for item in pma_catalogue['apps'] if item['id'] == phpmyadmin['id'])
        pma_manifest = ROOT / 'dist/apps' / pma_app_path / 'manifest.json'
        assert sha(pma_manifest.read_bytes()) == pma_record['manifest_sha256'] == pma_entry['sha256']
        assert json.loads(pma_manifest.read_bytes()).get('required_panel_features', []) == pma_record['required_panel_features'] == []
    elasticsearch = next(item for item in registry['apps'] if item['id'] == 'elasticsearch')
    if elasticsearch['version'] == '9.5.7-compat1':
        es_app_path = Path(elasticsearch['id']) / elasticsearch['version']
        es_release_root = ROOT / 'applications' / es_app_path
        es_record = json.loads((es_release_root / 'release.json').read_bytes())
        assert es_record['application'] == elasticsearch['id'] and es_record['application_version'] == elasticsearch['version']
        assert es_record['application_catalogue_channel'] == 'stable'
        assert es_record['panel_version'] == '0.1.0-dev.769-m808'
        assert es_record['source_commit'] == 'f415552d3204c47d25d76356b88a00c66e59ec50'
        assert es_record['source_inputs_sha256'] == '9bbece96362efe879fb6ef1644310eecf0e805303f92e67b152937518f89eb7f'
        es_catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        es_entry = next(item for item in es_catalogue['apps'] if item['id'] == elasticsearch['id'])
        es_manifest = ROOT / 'dist/apps' / es_app_path / 'manifest.json'
        assert sha(es_manifest.read_bytes()) == es_record['manifest_sha256'] == es_entry['sha256']
        assert json.loads(es_manifest.read_bytes()).get('required_panel_features', []) == es_record['required_panel_features'] == []
    for app_id, app_version in (('php-80', '8.0.30-compat2'), ('php-81', '8.1.34-compat2')):
        app = next(item for item in registry['apps'] if item['id'] == app_id)
        if app['version'] != app_version:
            continue
        legacy_release_root = ROOT / 'applications' / app_id / app_version
        legacy_record = json.loads((legacy_release_root / 'release.json').read_bytes())
        assert legacy_record['application'] == app_id and legacy_record['application_version'] == app_version
        assert legacy_record['panel_version'] == '0.1.0-dev.776-m808'
        assert legacy_record['source_commit'] == 'a2b3095a09e43582d00fdb0ace99f685957c9e45'
        assert legacy_record['source_inputs_sha256'] == 'e7487831727b8a6a909ad71820a3b331f011cb66d9c109933659dab8f7a290e3'
        assert legacy_record['required_panel_features'] == ['legacy-php-files-sync-v1']
        item = next(item for item in json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())['apps'] if item['id'] == app_id)
        legacy_manifest = (ROOT / 'dist/apps' / app_id / app_version / 'manifest.json').read_bytes()
        assert sha(legacy_manifest) == legacy_record['manifest_sha256'] == item['sha256']
        assert json.loads(legacy_manifest)['required_panel_features'] == legacy_record['required_panel_features']
        assert legacy_record['complete_source_archive']['inputs_sha256'] == legacy_record['source_inputs_sha256']
    protection_releases = {'website-tamper-proof': ['integrity-kernel-inode-journal-v1', 'b32889ec62ad7dd8500d7c959ddf7603abbe39f68c1477bc2044cd11dc90dcb7'], 'enterprise-tamper-proof': ['enterprise-integrity-kernel-ownership-v1', 'a0f68f0f1e521c1bd3cc565c928cf4d00976f32cf5719247ba1573c8a4ed747f']}
    protection = [item for item in registry['apps']
                  if item['id'] in protection_releases and item['version'] == '1.5.0']
    if protection:
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        records = []
        for item in protection:
            app = item['id']
            feature, digest = protection_releases[app]
            protection_release_root = ROOT / 'applications' / app / '1.5.0'
            protection_record = json.loads((protection_release_root / 'release.json').read_bytes())
            protection_entry = next(app_entry for app_entry in catalogue['apps'] if app_entry['id'] == app)
            protection_manifest = ROOT / 'dist/apps' / app / '1.5.0/manifest.json'
            assert protection_record['application'] == app and protection_record['application_version'] == item['version']
            assert protection_record['panel_version'] == '0.1.0-dev.764-m808'
            assert protection_record['source_commit'] == 'bbef49ec1eadca45f1c30d175d0c9f47150759e9'
            assert protection_record['source_inputs_sha256'] == '26e7b759a238c7b7218a44bf848d745ccffa951633bb229715c81bd2c20551c9'
            assert sha(protection_manifest.read_bytes()) == protection_record['manifest_sha256'] == protection_entry['sha256'] == digest
            assert sha((protection_release_root / 'manifest.json').read_bytes()) == digest
            assert json.loads(protection_manifest.read_bytes())['required_panel_features'] == protection_record['required_panel_features'] == [feature]
            records.append({key: value for key, value in protection_record.items()
                            if key not in {'application', 'application_version', 'manifest_sha256', 'required_panel_features'}})
        assert all(proof == records[0] for proof in records)
    php_policy = next(item for item in registry['apps'] if item['id'] == 'php-code-security')
    if php_policy['version'] == '1.3.1':
        php_root = ROOT / 'applications/php-code-security/1.3.1'
        php_record = json.loads((php_root / 'release.json').read_bytes())
        assert php_record['application'] == php_policy['id'] and php_record['application_version'] == php_policy['version']
        assert php_record['panel_version'] == '0.1.0-dev.764-m808'
        assert php_record['source_commit'] == 'bbef49ec1eadca45f1c30d175d0c9f47150759e9'
        assert php_record['source_inputs_sha256'] == '26e7b759a238c7b7218a44bf848d745ccffa951633bb229715c81bd2c20551c9'
        php_catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        php_entry = next(item for item in php_catalogue['apps'] if item['id'] == php_policy['id'])
        php_manifest = (ROOT / 'dist/apps/php-code-security/1.3.1/manifest.json').read_bytes()
        assert sha(php_manifest) == php_record['manifest_sha256'] == php_entry['sha256']
        assert (php_root / 'manifest.json').read_bytes() == php_manifest
        assert json.loads(php_manifest)['required_panel_features'] == php_record['required_panel_features'] == ['php-fpm-process-policy-v1']
    apache_waf = next(item for item in registry['apps'] if item['id'] == 'apache-waf')
    if apache_waf['version'] == '2.5.1':
        app_path = Path('apache-waf/2.5.1')
        apache_root = ROOT / 'applications' / app_path
        apache_record = json.loads((apache_root / 'release.json').read_bytes())
        apache_manifest = (ROOT / 'dist/apps' / app_path / 'manifest.json').read_bytes()
        assert apache_record['application'] == 'apache-waf' and apache_record['application_version'] == apache_waf['version']
        assert apache_record['panel_version'] == '0.1.0-dev.795-m808'
        assert apache_record['source_commit'] == '81a38c95c54c5f576d3cc74513ae5867cd307ee0'
        assert apache_record['complete_source_archive']['inputs_sha256'] == apache_record['source_inputs_sha256']
        assert (apache_root / 'manifest.json').read_bytes() == apache_manifest
        apache_catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        apache_entry = next(item for item in apache_catalogue['apps'] if item['id'] == 'apache-waf')
        assert sha(apache_manifest) == apache_record['manifest_sha256'] == apache_entry['sha256']
        assert json.loads(apache_manifest)['required_panel_features'] == apache_record['required_panel_features'] == [
            'apache-native-body-site-transactions-v1', 'apache-native-cc-site-transactions-v1', 'apache-cc-log-archive-v1',
        ]
    verify_november_php_release(registry)
    files_sync = next(item for item in registry['apps'] if item['id'] == 'files-sync')
    if files_sync['version'] == '2.0.2':
        release_root = ROOT / 'applications/files-sync/2.0.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'files-sync' and record['application_version'] == files_sync['version']
        assert record['panel_version'] == '0.1.0-dev.779-m808'
        assert record['source_commit'] == '80e16796a63abc2ca24e407f6e95586fd72b7def'
        assert record['source_inputs_sha256'] == 'ec5a3c2776412b620c4623cd755d98cf2d30426fa058ae30c2afdc1c811fab3e'
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in catalogue['apps'] if item['id'] == 'files-sync')
        manifest = ROOT / 'dist/apps/files-sync/2.0.2/manifest.json'
        assert sha(manifest.read_bytes()) == record['manifest_sha256'] == entry['sha256']
        assert sha((release_root / 'manifest.json').read_bytes()) == entry['sha256']
        assert json.loads(manifest.read_bytes())['required_panel_features'] == record['required_panel_features']
        assert record['required_panel_features'] == ['files-sync-root-independent-backup-v1', 'files-sync-unpublished-retention-v1']

    waf, = [item for item in registry['apps'] if item['id'] == 'nginx-waf']
    if waf['version'] == '2.6.1':
        release_root = ROOT / 'applications/nginx-waf/2.6.1'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == waf['id'] and record['application_version'] == waf['version']
        assert record['panel_version'] == '0.1.0-dev.792-m808'
        assert record['source_commit'] == 'c3a2e3195de2e4a1fc0aab01e18d42dcca1628bd'
        assert record['source_inputs_sha256'] == 'd7d3ae7e642ad2747e643c72ce9f5ce1047666c3f630b521fc40494fd166ee17'
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry, = [item for item in catalogue['apps'] if item['id'] == waf['id']]
        manifest = (ROOT / 'dist/apps/nginx-waf/2.6.1/manifest.json').read_bytes()
        assert sha(manifest) == record['manifest_sha256'] == entry['sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == ['waf-country-debian12-v1']
    analytics = next(item for item in registry['apps'] if item['id'] == 'website-analytics')
    analytics_publications = {
        '2.4.7': ('0.1.0-dev.801-m808', 'a98a83170435087428642ba78e0552bafc374975',
                  '128e745339b229ba086e4524419e269ada64496afea08e41c9f195c4414f1e43',
                  10, 'website-analytics-campaign-attribution-v1'),
        '2.4.8': ('0.1.0-dev.802-m808', '7e147de145e4e0c5240a208cd46becd4259a9669',
                  '5f999612ef9cc3599b9199dc7da70ae1db1eb790e3a86a8218be72b82ecb5af9',
                  11, 'website-analytics-collection-exclusions-v1'),
        '2.4.9': ('0.1.0-dev.803-m808', '4ba40f88205e3e874b98125eb45df9305208819d',
                  '903da8059338bd61d2b4fa36a29f9deae5d918d3f5b7365e98206a31b43452cf',
                  12, 'website-analytics-advertising-v1'),
        '2.4.10': ('0.1.0-dev.804-m808', '532d0b50d309b65a663af866ecaff63d1b540f08',
                   '2c81f735a6a5ca242e46d72f4823d020d09fb5d73035aed2e0fc72fa678bed26',
                   13, 'website-analytics-saved-funnels-v1'),
        '2.4.11': ('0.1.0-dev.811-m808', '0c3f0481f5c4a21685483b6a44d3bca4c1d50996',
                   '445b1429c1362d6b68ca73319fcd8974cc9f07fa2960cf31129e1c799a2d28a5',
                   14, 'website-analytics-dashboard-v1'),
    }
    if analytics['version'] in analytics_publications:
        panel_version, source_commit, input_digest, feature_count, added_feature = analytics_publications[analytics['version']]
        app_path = Path(analytics['id']) / analytics['version']
        release_root = ROOT / 'applications' / app_path
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == analytics['id'] and record['application_version'] == analytics['version']
        assert record['application_catalogue_channel'] == 'stable'
        assert record['panel_version'] == panel_version and record['source_commit'] == source_commit
        assert record['source_inputs_sha256'] == input_digest
        assert record['complete_source_archive']['inputs_sha256'] == input_digest
        assert all(archive['inputs_sha256'] == input_digest for archive in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == analytics['id'])
        manifest = (ROOT / 'dist/apps' / app_path / 'manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features']
        assert len(record['required_panel_features']) == feature_count
        assert record['required_panel_features'][-1] == added_feature
    daily = next(item for item in registry['apps'] if item['id'] == 'daily-report')
    if daily['version'] == '1.4.3':
        release_root = ROOT / 'applications/daily-report/1.4.3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'daily-report' and record['application_version'] == daily['version']
        assert record['panel_version'] == '0.1.0-dev.805-m808'
        assert record['source_commit'] == 'c81764bc6054f99885c53029898bb44068fa7e3b'
        assert record['source_inputs_sha256'] == '78c2a7adde8de57142552d5b869242df6b5472f51faab71cf4ee26807ea5538e'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(package['inputs_sha256'] == record['source_inputs_sha256'] for package in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == daily['id'])
        manifest = (ROOT / 'dist/apps/daily-report/1.4.3/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'daily-report-schedule-v1', 'daily-report-outbound-workspace-v1', 'daily-report-archive-date-range-v1']
    disk = next(item for item in registry['apps'] if item['id'] == 'disk-analysis')
    if disk['version'] == '1.4.2':
        release_root = ROOT / 'applications/disk-analysis/1.4.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == disk['id'] and record['application_version'] == disk['version']
        assert record['panel_version'] == '0.1.0-dev.806-m808'
        assert record['source_commit'] == '8373278e0479781d78db9b918c07467e63bedb03'
        assert record['source_inputs_sha256'] == 'efa9cc3a351d521a0b4a013d35e82d7d6dc9477bc7c1d6d67dab3ba4aacc6d6b'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        catalogue = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in catalogue['apps'] if item['id'] == disk['id'])
        manifest = (ROOT / 'dist/apps/disk-analysis/1.4.2/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == record['manifest_sha256'] == entry['sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'disk-inode-usage-v1', 'disk-host-jobs-v1', 'disk-host-cancel-seal-v1', 'disk-host-file-age-v1']
    if daily['version'] == '1.4.4':
        release_root = ROOT / 'applications/daily-report/1.4.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == daily['id'] and record['application_version'] == daily['version']
        assert record['panel_version'] == '0.1.0-dev.807-m808'
        assert record['source_commit'] == '6dfe12e1805523930af6860b3c14de75cc5da294'
        assert record['source_inputs_sha256'] == '39b2902d924ed899249d2e2e1361e19433923ec1eed0bfdb5cecf83662c17b45'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == daily['id'])
        manifest = (ROOT / 'dist/apps/daily-report/1.4.4/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'daily-report-schedule-v1', 'daily-report-outbound-workspace-v1',
            'daily-report-archive-date-range-v1', 'daily-report-heading-v1']
    platform_ops = next(item for item in registry['apps'] if item['id'] == 'platform-ops')
    if platform_ops['version'] == '1.3.4':
        release_root = ROOT / 'applications/platform-ops/1.3.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == platform_ops['id'] and record['application_version'] == platform_ops['version']
        assert record['panel_version'] == '0.1.0-dev.809-m808'
        assert record['source_commit'] == 'eac23848ef511e6eb67b21886455c422255f2345'
        assert record['source_inputs_sha256'] == 'db0bd05e38e2c833096597575de24cfc16b0ced5a7db596dbe1bd7b0d51356be'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == platform_ops['id'])
        manifest = (ROOT / 'dist/apps/platform-ops/1.3.4/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'platform-maintenance-v1', 'platform-maintenance-fleet-check-v1',
            'platform-resource-alerts-v1', 'platform-load-alerts-v2']
    if platform_ops['version'] == '1.3.5':
        base = ROOT / 'applications/platform-ops/1.3.5'
        record = json.loads((base / 'release.json').read_bytes())
        assert record['application'] == platform_ops['id'] and record['application_version'] == platform_ops['version']
        assert record['panel_version'] == '0.1.0-dev.827-m808'
        assert record['source_commit'] == '6fe3c6caca5fed43517d7ac4de694a563724affd'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == platform_ops['id'])
        manifest = (ROOT / 'dist/apps/platform-ops/1.3.5/manifest.json').read_bytes()
        assert manifest == (base / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'platform-maintenance-v1', 'platform-maintenance-fleet-check-v1',
            'platform-resource-alerts-v1', 'platform-load-alerts-v2', 'platform-swap-alerts-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64', 'amd64'}
        assert all(proof['actualAuthenticatedHTTPSAgent'] and proof['retainedHostRuleAndGrant']
                   for proof in record['isolated_native_signed_store_upgrade'].values())
    diagnosis = next(item for item in registry['apps'] if item['id'] == 'site-diagnosis')
    if diagnosis['version'] == '1.3.2':
        release_root = ROOT / 'applications/site-diagnosis/1.3.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == diagnosis['id'] and record['application_version'] == diagnosis['version']
        assert record['panel_version'] == '0.1.0-dev.810-m808'
        assert record['source_commit'] == '9ea6216e8353ed695e1ff3e5a87ebd47c09b0c6a'
        assert record['source_inputs_sha256'] == 'e03953906f3928a5c6178e8c77ba1b1ff289104c3fa65846d11f2066916640cb'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == diagnosis['id'])
        manifest = (ROOT / 'dist/apps/site-diagnosis/1.3.2/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'site-diagnosis-apache-v1', 'site-diagnosis-history-v1']
    if monitor['version'] == '1.4.3':
        release_root = ROOT / 'applications/file-monitor/1.4.3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'file-monitor' and record['application_version'] == monitor['version']
        assert record['panel_version'] == '0.1.0-dev.812-m808'
        assert record['source_commit'] == 'f55d32809865b24115b8432b55e44ff3a7e9c6f6'
        assert record['source_inputs_sha256'] == 'c2499cab7656ed0593764c94c39583b8b6829f9134c78e3fc9c315da83de9db4'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert all(artifact['inputs_sha256'] == record['source_inputs_sha256'] for artifact in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == monitor['id'])
        manifest = (ROOT / 'dist/apps/file-monitor/1.4.3/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'file-monitor-policy-workspace-v1', 'file-monitor-event-snapshot-v1']
    if diagnosis['version'] == '1.3.3':
        release_root = ROOT / 'applications/site-diagnosis/1.3.3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == diagnosis['id'] and record['application_version'] == diagnosis['version']
        assert record['panel_version'] == '0.1.0-dev.828-m808'
        assert record['source_commit'] == 'f01963e0a6a85f67cc620518527e989f2e1b3d5c'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == diagnosis['id'])
        manifest = (ROOT / 'dist/apps/site-diagnosis/1.3.3/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'site-diagnosis-apache-v1', 'site-diagnosis-history-v1', 'site-diagnosis-https-redirect-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64', 'amd64'}
        assert all(p['https_status_200_404'] and p['original_history_bytes_preserved']
                   for p in record['isolated_native_signed_store_upgrade'].values())
    if files_sync['version'] == '2.0.3':
        release_root = ROOT / 'applications/files-sync/2.0.3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'files-sync' and record['application_version'] == '2.0.3'
        assert record['panel_version'] == '0.1.0-dev.829-m808'
        assert record['source_commit'] == 'dad4b05eef1addda9bc9d0a911297eb3161f0503'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == 'files-sync')
        manifest = (ROOT / 'dist/apps/files-sync/2.0.3/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'files-sync-root-independent-backup-v1', 'files-sync-unpublished-retention-v1', 'files-sync-saved-plan-preview-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64', 'amd64'}
        assert all(p['no_preview_writes'] and p['saved_plan_execution_matches_preview']
                   for p in record['isolated_native_signed_store_upgrade'].values())
    if monitor['version'] == '1.4.4':
        release_root = ROOT / 'applications/file-monitor/1.4.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == monitor['id'] and record['application_version'] == monitor['version']
        assert record['panel_version'] == '0.1.0-dev.830-m808' and record['source_commit'] == 'e9da4cb5326baf15820e6a4750a943e0de419975'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == monitor['id'])
        manifest = (ROOT / 'dist/apps/file-monitor/1.4.4/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'file-monitor-policy-workspace-v1', 'file-monitor-event-snapshot-v1', 'file-monitor-policy-pagination-v1']
        for field in ('isolated_native_signed_store_upgrade', 'isolated_native_signed_store_upgrade_from_1_4_1'):
            assert set(record[field]) == {'arm64', 'amd64'}
            assert all(report['actual_inotify'] and report['normal_policy_101_creation'] and
                       report['preserved_baselines'] == 100 and report['preserved_event_batches'] == 21
                       and report['active_catalog_contracts_verified'] == 40 for report in record[field].values())
        browser = record['isolated_packaged_browser']
        assert browser['packagedWeb'] and browser['desktopAndMobile'] and browser['realPauseResume'] and browser['total'] == 101
    if platform_ops['version'] == '1.3.6':
        release_root = ROOT / 'applications/platform-ops/1.3.6'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'platform-ops' and record['application_version'] == '1.3.6'
        assert record['previous_version'] == '1.3.5'
        assert record['panel_version'] == '0.1.0-dev.832-m808'
        assert record['source_commit'] == '268b6ee78137f93f328429e147e2c99f1b29862a'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == platform_ops['id'])
        manifest = (ROOT / 'dist/apps/platform-ops/1.3.6/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'platform-maintenance-v1', 'platform-maintenance-fleet-check-v1',
            'platform-resource-alerts-v1', 'platform-load-alerts-v2', 'platform-swap-alerts-v1',
            'platform-host-alert-lifecycle-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64', 'amd64'}
        assert all(proof['actualAuthenticatedHTTPSAgent'] and proof['originalAlertClosed'] and
                   proof['newAlertAfterExplicitRebind'] and proof['retainedHostRuleAndGrant']
                   for proof in record['isolated_native_signed_store_upgrade'].values())
    if monitor['version'] == '1.4.5':
        release_root = ROOT / 'applications/file-monitor/1.4.5'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'file-monitor' and record['application_version'] == '1.4.5'
        assert record['previous_version'] == '1.4.4'
        assert record['panel_version'] == '0.1.0-dev.833-m808'
        assert record['source_commit'] == 'f9d34430dd1a231c7d22954d0fc98805bd1b6adb'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == monitor['id'])
        manifest = (ROOT / 'dist/apps/file-monitor/1.4.5/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'file-monitor-policy-workspace-v1','file-monitor-event-snapshot-v1',
            'file-monitor-policy-pagination-v1','file-monitor-baseline-restore-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64','amd64'}
        assert all(proof['retainedSignedBaselinePolicyAndPreviousBytes'] and proof['oldPreviewRejected'] and proof['actualAudit']
                   for proof in record['isolated_native_signed_store_upgrade'].values())
        browser = record['isolated_signed_browser']
        assert browser['desktopAndMobile'] and browser['fromSignedProgrammeAssets'] and browser['realBrowserWriteRequests'] == 1
    if monitor['version'] == '1.4.6':
        release_root = ROOT / 'applications/file-monitor/1.4.6'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'file-monitor' and record['application_version'] == '1.4.6'
        assert record['previous_version'] == '1.4.5'
        assert record['panel_version'] == '0.1.0-dev.834-m808'
        assert record['source_commit'] == 'a580376a96fb2c2b5063b5d5cd7f80c93d067280'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == monitor['id'])
        manifest = (ROOT / 'dist/apps/file-monitor/1.4.6/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'file-monitor-policy-workspace-v1','file-monitor-event-snapshot-v1',
            'file-monitor-policy-pagination-v1','file-monitor-baseline-restore-v1','file-monitor-restore-undo-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64','amd64'}
        assert all(proof['retainedSignedBaselinePolicyAndPreviousBytes'] and proof['oldPreviewRejected'] and proof['actualAudit'] and
                   proof['actualUndo'] and proof['undoRefusedAfterInterveningEdit']
                   for proof in record['isolated_native_signed_store_upgrade'].values())
        browser = record['isolated_signed_browser']
        assert browser['desktopAndMobile'] and browser['fromSignedProgrammeAssets'] and browser['realBrowserWriteRequests'] == 2 and browser['actualUndo']
    docker = next(app for app in registry['apps'] if app['id'] == 'docker-manager')
    if docker['version'] == '29.10.1-compat2':
        release_root = ROOT / 'applications/docker-manager/29.10.1-compat2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'docker-manager' and record['application_version'] == docker['version']
        assert record['previous_version'] == '29.10.1-compat1'
        assert record['panel_version'] == '0.1.0-dev.835-m808'
        assert record['source_commit'] == 'd930843e40c1be7c830984c0b4f955bba030024d'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == docker['id'])
        manifest = (ROOT / 'dist/apps/docker-manager/29.10.1-compat2/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'docker-container-metrics-v1','docker-engine-29101-v1','docker-volume-references-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64','amd64'}
        assert all(proof['actual_engine'] == '29.10.1' and proof['engineWrites'] == 0 and proof['sameJobOnReplay'] and
                   proof['runningStoppedAndAnonymous'] and proof['mountModesVerified']
                   for proof in record['isolated_native_signed_store_upgrade'].values())
        browser = record['isolated_signed_browser']
        assert browser['desktopAndMobile'] and browser['fromSignedProgrammeAssets'] and browser['runningAndStopped']
        assert browser['dockerWrites'] == 0 and browser['actualVolumeModes'] and browser['readFailureRecovery']
    if nfs[0]['version'] == '1.3.5':
        release_root = ROOT / 'applications/nfs-manager/1.3.5'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'nfs-manager' and record['application_version'] == nfs[0]['version']
        assert record['previous_version'] == '1.3.4'
        assert record['panel_version'] == '0.1.0-dev.836-m808'
        assert record['source_commit'] == 'b3f590272734e2206eec0b7f0f6003079559f7d9'
        assert record['complete_source_archive']['inputs_sha256'] == record['source_inputs_sha256']
        assert set(record['programme_archives']) == {'arm64', 'amd64'}
        assert all(asset['inputs_sha256'] == record['source_inputs_sha256'] for asset in record['programme_archives'].values())
        signed = json.loads((ROOT / 'dist/catalog-v1.json').read_bytes())
        entry = next(item for item in signed['apps'] if item['id'] == nfs[0]['id'])
        manifest = (ROOT / 'dist/apps/nfs-manager/1.3.5/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == entry['sha256'] == record['manifest_sha256']
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features'] == [
            'nfs-site-archive-preflight-v1', 'nfs-fixed-service-entry-v1', 'nfs-native-client-config-v1',
            'nfs-native-store-update-v1', 'nfs-kernel-mount-mode-v1']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64', 'amd64'}
        assert all(proof['actualVFSReadOnlyOnWritableSuperblock'] and proof['actualReadWriteAndFSync'] and
                   proof['readOnlyRejectedWriteWithEROFS'] and proof['mismatchReportedWithoutLosingMount'] and
                   proof['originalServerProcessConfigurationAndMountRecordPreserved'] and
                   proof['active_catalog_contracts_verified'] == 40
                   for proof in record['isolated_native_signed_store_upgrade'].values())
        browser = record['isolated_signed_browser']
        assert browser['desktopAndMobile'] and browser['fromSignedProgrammeAssets'] and browser['actualNFSClientReport']
        assert browser['showsExistingKernelMount'] and browser['showsReadWriteMismatch'] and browser['mutatingNFSRequests'] == 0
    ids = next(app for app in registry['apps'] if app['id'] == 'network-threat-detection')
    if ids['version'] == '1.3.4':
        release_root = ROOT / 'applications/network-threat-detection/1.3.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == ids['id'] and record['application_version'] == ids['version']
        assert record['previous_version'] == '1.3.1'
        assert record['panel_version'] == '0.1.0-dev.837-m808' and record['source_commit'] == 'bdd9ae9cda82eed0ae7c2316beadbd1c517ac232'
        assert record['required_panel_features'] == ['network-ids-independent-archive-v1']
        manifest = (ROOT / 'dist/apps/network-threat-detection/1.3.4/manifest.json').read_bytes()
        assert manifest == (release_root / 'manifest.json').read_bytes()
        assert sha(manifest) == record['manifest_sha256'] == '36d684dd104842e3c89d04cedb7b9b5c17c3560052cc101a0f4b4a94adcf77aa'
        assert json.loads(manifest)['required_panel_features'] == record['required_panel_features']
        assert set(record['isolated_native_signed_store_upgrade']) == {'arm64','amd64'}
        assert all(proof['rule_assets_verified'] == 6 and proof['native_rules_loaded'] == 1517 and
                   proof['archive_old_writer_isolated'] and proof['original_service_and_files_preserved'] and
                   proof['legacy_744_signed_rules_binding_verified'] and proof['active_catalog_contracts_verified'] == 40
                   for proof in record['isolated_native_signed_store_upgrade'].values())
        assert record['signed_rule_data']['sequence_at_qualification'] == 5
    assert record['programme_repository'] == REPOSITORY
    version = record['panel_version']
    assert re.fullmatch(r'0\.1\.0-dev\.[1-9][0-9]*-m808', version)
    assert record['programme_tag'] == 'v' + version
    assert record['official_programme_publisher_key_sha256'] == KEY_SHA
    key = release_root / 'panel-release-signing.pub'
    assert sha(key.read_bytes()) == KEY_SHA
    native, full = record['programme_archives'][arch], record['complete_source_archive']
    assert native['archive'] == 'panel-' + version + '-linux-' + arch + '.tar.gz'
    assert full['name'] == 'panel-' + version + '-source.tar.gz'
    assert native['inputs_sha256'] == full['inputs_sha256']
    with tempfile.TemporaryDirectory(prefix='yunzhan-history-') as directory:
        historical = Path(directory)
        # Keep the exact signed catalogue shipped at 5282dc164c8480d748aeacc0190484d573c6f45c.
        bundle = (ROOT / 'tests/m808-catalog.bundle.json').read_bytes()
        assert sha(bundle) == '9260475a1f2b5113b73667a7e96fe0ddf025508d616a746de4174bccf6fc7d24'
        (historical / 'signatures').mkdir()
        (historical / 'signatures/catalog-v1.bundle.json').write_bytes(bundle)
        (historical / 'dist').symlink_to(ROOT / 'dist', target_is_directory=True)
        consume(go, arch, key, version, native, full, historical, files_sync)

    # Both native runners compile the same release sources. The published AMD64
    # archive authenticates their input index and is never executed by this test.
    version = '1.1.0-dev.20261216-m847'
    digest = '6ec45a9cb8de350819a1765e30e943e8fb67781d0c9a955c8fd18be7521c86fe'
    native = dict(archive='panel-' + version + '-linux-amd64.tar.gz', bytes=45243087,
                  sha256='b1b42991313e0eb26a883a8587c887ab8c79d9f5a0a65561ef673fc43cd27a17')
    full = dict(name='panel-' + version + '-source.tar.gz', bytes=19127277, inputs_sha256=digest,
                sha256='07c20d7c2c642fc0f3401e3232255b11fd9cfe89f292cdc5541aeb62594e99cc', source_files=4882)
    consume(go, arch, key, version, native, full, ROOT, files_sync)


def consume(go, arch, key, version, native, full, publication, files_sync):
    current = publication == ROOT
    url = 'https://github.com/' + REPOSITORY + '/releases/download/v' + version + '/'
    with tempfile.TemporaryDirectory(prefix='yunzhan-published40-') as temporary:
        private = Path(temporary)
        os.chmod(private, 0o700)
        package = private / native['archive']
        raw = fetch(url + package.name, package, 128 * 1024 * 1024)
        assert len(raw) == native['bytes'] and sha(raw) == native['sha256']
        manifest = private / (package.name + '.manifest')
        signature = private / (package.name + '.sig')
        expected = ('PANEL_SIGNED_FORMAT=1\nPANEL_ARCHIVE=' + package.name + '\nPANEL_SHA256=' + native['sha256'] + '\n').encode()
        assert fetch(url + manifest.name, manifest, 4096) == expected
        assert len(fetch(url + signature.name, signature, 64)) == 64
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(key), '-in', str(manifest), '-sigfile', str(signature)], check=True)
        with tarfile.open(package, 'r:gz') as archive:
            prefix = package.name[:-7]
            members(archive, prefix, 10000, 512 * 1024 * 1024)
            index_raw = archive.extractfile(prefix + '/SOURCE_INPUTS.json').read(16 * 1024 * 1024 + 1)
        assert len(index_raw) <= 16 * 1024 * 1024
        index = json.loads(index_raw)
        assert index['format'] == 1 and index['inputs_sha256'] == full['inputs_sha256']
        assert sha(json.dumps(index['files'], sort_keys=True, separators=(',', ':')).encode()) == index['inputs_sha256']
        source_archive = private / full['name']
        raw = fetch(url + source_archive.name, source_archive, 64 * 1024 * 1024)
        assert len(raw) == full['bytes'] and sha(raw) == full['sha256']
        source = private / 'source'
        source.mkdir(mode=0o700)
        with tarfile.open(source_archive, 'r:gz') as archive:
            prefix = 'yzpanel-' + version if current else source_archive.name[:-7]
            contents = members(archive, prefix, 10000, 256 * 1024 * 1024, git_archive=current)
            for item in contents:
                relative = PurePosixPath(item.name).relative_to(prefix)
                if not relative.parts:
                    assert item.isdir()
                    continue
                if current:
                    # The git export also contains documentation and ancillary tools.
                    # Materialize only signed inputs, using their indexed modes.
                    if item.isdir() or str(relative) not in index['files']:
                        continue
                    item.mode = index['files'][str(relative)]['mode']
                    assert item.mode in (0o600, 0o644, 0o755)
                dest = source.joinpath(*relative.parts)
                if item.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(item) as src, dest.open('xb') as out:
                        shutil.copyfileobj(src, out)
                    dest.chmod(item.mode)
        if current:
            (source / 'SOURCE_INPUTS.json').write_bytes(index_raw)
        assert json.loads((source / 'SOURCE_INPUTS.json').read_bytes()) == index
        count = verify_source(source, index)
        assert count == full['source_files'] and count >= 4392
        observer = source / 'internal/appcatalog/current_active40_external_observer_test.go'
        with observer.open('xb') as out:
            out.write((ROOT / 'tests/active40-consumer-observer.go').read_bytes())
        verify_source(source, index, True)
        env = dict(os.environ, GOTOOLCHAIN='local', GOFLAGS='-p=2', GOMAXPROCS='2', CGO_ENABLED='0')
        result = subprocess.run([str(go), 'test', '-json', '-count=1', '-run', '^TestActiveFortySignedManifestABI$', '-ldflags=-X local/panel/internal/appcatalog.officialCatalogChannel=stable', './internal/appcatalog', '-args', '-active40-registry-root', str(publication)], cwd=source, env=env, capture_output=True, timeout=600)
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        assert result.returncode == 0
        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert not any(e.get('Action') in ('skip', 'fail') for e in events)
        catalog = json.loads(json.loads((publication / 'signatures/catalog-v1.bundle.json').read_bytes())['catalog'])
        expected = {'TestActiveFortySignedManifestABI'} | {'TestActiveFortySignedManifestABI/' + item['id'] for item in catalog['apps']}
        passed = [e['Test'] for e in events if e.get('Action') == 'pass' and e.get('Test')]
        assert len(catalog['apps']) == 40 and len(passed) == 41 and set(passed) == expected
        if current:
            # Run the signed refresh against this release's Linux handlers,
            # independently of the original capture-only SDK regression suite.
            fixture = ROOT / 'tests/ids-data-verifier'
            mod = private / 'verification.mod'
            shutil.copyfile(fixture / 'go.mod', mod)
            shutil.copyfile(fixture / 'go.sum', mod.with_suffix('.sum'))
            ids_env = dict(env, CGO_ENABLED='1', YZ_VERIFY_CURRENT_IDS='1')
            subprocess.run([str(go), 'mod', 'edit', '-modfile=' + str(mod),
                            '-replace=local/panel=' + str(source)], cwd=fixture, env=ids_env, check=True)
            command = [str(go), 'test', '-race', '-json', '-count=1', '-mod=mod',
                       '-modfile=' + str(mod), './...']
            checks = subprocess.run(command, cwd=fixture, env=ids_env, stdout=subprocess.PIPE, timeout=480)
            sys.stdout.buffer.write(checks.stdout)
            checks.check_returncode()
            results = [json.loads(line) for line in checks.stdout.splitlines()]
            assert not any(r['Action'] in ('skip', 'fail') for r in results)
            assert any(r.get('Test') == 'TestStableIDSRuleDataRefreshVerifiesCurrentSignaturesAndReviewedRules'
                       and r['Action'] == 'pass' for r in results)
        if files_sync['version'] == '2.0.2':
            assert os.geteuid() != 0, 'the OpenSSH transfer must run under the unprivileged runner account'
            sftp_binary = Path('/usr/lib/openssh/sftp-server')
            assert sftp_binary.is_file() and os.access(sftp_binary, os.X_OK)
            sftp_env = dict(env, PANEL_REMOTE_SYNC_NATIVE_SFTP_QA='1',
                            PANEL_REMOTE_SYNC_CI_SOURCE='files-sync-root-independent-backup-v1',
                            PANEL_REMOTE_SYNC_NATIVE_SFTP_SHA256=sha(sftp_binary.read_bytes()))
            fixture = 'TestRemoteIndependentCopyStableReleaseWritesCompatibleRecord'
            run = subprocess.run([str(go), 'test', '-json', '-count=1', '-run', '^' + fixture + '$',
                                  './internal/executor'], cwd=source, env=sftp_env, capture_output=True,
                                 timeout=600, umask=0o077)
            sys.stdout.buffer.write(run.stdout)
            sys.stderr.buffer.write(run.stderr)
            assert run.returncode == 0
            native_events = [json.loads(line) for line in run.stdout.splitlines()]
            assert not any(e.get('Action') in ('skip', 'fail') for e in native_events)
            assert [e['Test'] for e in native_events if e.get('Action') == 'pass' and e.get('Test')] == [fixture]
        verify_source(source, index, True)
        print(json.dumps({'version': version, 'actual_native_linux_arch': arch, 'tests_passed': 41, 'skips': 0, 'source_files': count, 'signed_programme_source_inputs': index['inputs_sha256'], 'production_overlays': 0, 'normal_installation_accepted': False, 'all40_commercial': False}))


if __name__ == '__main__':
    main()
