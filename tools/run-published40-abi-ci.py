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
CHANNEL = 'candidate'
PUBLICATION = ROOT / 'candidate'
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


def members(archive, prefix, maximum, total_limit):
    seen, total = set(), 0
    result = archive.getmembers()
    assert 0 < len(result) <= maximum
    for item in result:
        path = PurePosixPath(item.name)
        assert not path.is_absolute() and '..' not in path.parts and path.parts[0] == prefix
        assert str(path) == item.name.rstrip('/') and item.name not in seen
        assert item.isfile() or item.isdir(), 'Links and special members are refused'
        assert item.mode & ~0o777 == 0 and not item.mode & 0o022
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
    catalog = json.loads((PUBLICATION / 'dist/catalog-v1.json').read_bytes())
    ftp = [item for item in catalog['apps'] if item['id'] == 'pure-ftpd']
    assert len(ftp) == 1
    nfs = [item for item in catalog['apps'] if item['id'] == 'nfs-manager']
    assert len(nfs) == 1
    monitor = next(item for item in catalog['apps'] if item['id'] == 'file-monitor')
    docker = next(item for item in catalog['apps'] if item['id'] == 'docker-manager')
    pma = next(item for item in catalog['apps'] if item['id'] == 'phpmyadmin')
    openlitespeed = next(item for item in catalog['apps'] if item['id'] == 'openlitespeed')
    elastic = next(item for item in catalog['apps'] if item['id'] == 'elasticsearch')
    if elastic['version'] == '9.5.7-compat1':
        release_root = ROOT / 'applications/elasticsearch/9.5.7-compat1'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == elastic['id'] and record['application_version'] == elastic['version']
        assert record['application_catalogue_channel'] == CHANNEL and record['required_panel_features'] == []
        assert record['panel_version'] == '0.1.0-dev.767-c808candidate11'
        assert record['source_commit'] == 'fe20cc69bebe8cd602319e1d59d57591ba6827e1'
        assert record['source_inputs_sha256'] == 'f0b8e4f76e7786d0ae276045e3d2de6a77f5f3adebe29a526fa03584008f2728'
        manifest = PUBLICATION / 'dist/apps/elasticsearch/9.5.7-compat1/manifest.json'
        assert sha(manifest.read_bytes()) == record['manifest_sha256'] == elastic['sha256'] == '82774c39afa10bd72a2829df3b571138cfa5382135dc7a701f1fa29e651517f2'
        assert json.loads(manifest.read_bytes())['delivery']['target'] == 'elasticsearch-957-snapshot'
    elif pma['version'] == '5.2.3-compat3' and openlitespeed['version'] == '1.9.4-compat3':
        release_root = ROOT / 'applications/phpmyadmin/5.2.3-compat3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['panel_version'] == '0.1.0-dev.765-c808candidate10'
        assert record['source_commit'] == '9d7721dee0914c3358abc743b430b5dc0df5cbd4'
        assert record['source_inputs_sha256'] == 'eccca1c9bf3748a4f467b85ef2c768a23fb7f6be94e93dd564d7661b3cbe7370'
        for item, expected in ((pma, '583aa19e9b6434162e09417ee0f4050efe595d6e6f041f47ea50e4ea6ca3603a'),
                               (openlitespeed, 'f4c2495ef5467661f499eba1aec2ef72ca5dbd7425e2dbf6108febdf3b28b0ae')):
            metadata = ROOT / 'applications' / item['id'] / item['version']
            bound = json.loads((metadata / 'release.json').read_bytes())
            manifest = PUBLICATION / 'dist/apps' / item['id'] / item['version'] / 'manifest.json'
            assert bound['application'] == item['id'] and bound['application_version'] == item['version']
            assert bound['application_catalogue_channel'] == CHANNEL and bound['required_panel_features'] == []
            assert sha(manifest.read_bytes()) == bound['manifest_sha256'] == item['sha256'] == expected
            assert bound['source_commit'] == record['source_commit'] and bound['source_inputs_sha256'] == record['source_inputs_sha256']
            assert bound['programme_archives'] == record['programme_archives']
            assert bound['complete_source_archive'] == record['complete_source_archive']
            assert bound['programme_tag'] == record['programme_tag'] and bound['panel_version'] == record['panel_version']
            assert sha((metadata / 'panel-release-signing.pub').read_bytes()) == KEY_SHA
    elif docker['version'] == '29.10.1-compat1':
        release_root = ROOT / 'applications/docker-manager/29.10.1-compat1'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'docker-manager' and record['application_version'] == docker['version']
        assert record['required_panel_features'] == ['docker-container-metrics-v1', 'docker-engine-29101-v1']
        assert record['panel_version'] == '0.1.0-dev.754-c808candidate7'
        assert record['source_commit'] == '644a0c66a492599f6d5ca7b4c9bac7dda7653cbd'
        assert record['source_inputs_sha256'] == '82b50d81ab80ddd5511fbc131c6665cf7158543119cdd58fadb5690c1ab8b90e'
        manifest = PUBLICATION / 'dist/apps/docker-manager/29.10.1-compat1/manifest.json'
        assert sha(manifest.read_bytes()) == record['manifest_sha256'] == docker['sha256']
        assert json.loads(manifest.read_bytes())['required_panel_features'] == record['required_panel_features']
    elif monitor['version'] == '1.4.2':
        release_root = ROOT / 'applications/file-monitor/1.4.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'file-monitor' and record['application_version'] == '1.4.2'
        assert record['required_panel_features'] == ['file-monitor-policy-workspace-v1']
        assert record['panel_version'] == '0.1.0-dev.746-c808candidate1'
        assert record['source_inputs_sha256'] == 'b3ce55af357826ba953ddba8d16ca25cd4dfd75873aaecd280ece70b05108ffe'
        assert sha((release_root / 'manifest.json').read_bytes()) == '445eb64dece26468d6b357a8b9f378f3afcde6331bfae905ca54bf6b30674c04'
    elif ftp[0]['version'] == '1.0.54-compat11':
        release_root = ROOT / 'applications/pure-ftpd/1.0.54-compat11'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'pure-ftpd' and record['application_version'] == '1.0.54-compat11'
        assert record['required_panel_features'] == ['pure-ftpd-transfer-history-v1', 'pure-ftpd-confined-build-v1', 'pure-ftpd-account-workspace-v1', 'pure-ftpd-server-transfer-capability-v1']
        assert record['panel_version'] == '0.1.0-dev.745-c808candidate1'
        assert record['source_inputs_sha256'] == 'bece479f7ec865a0065a2ee135a87b27e44f0e54af2e8f1bbda356c4855efa81'
        assert sha((release_root / 'manifest.json').read_bytes()) == '22ac8bbb72c1c2e7b8e7b87a0f0937705bd97830c55985e6ca7b57903c81096a'
    elif nfs[0]['version'] == '1.3.4':
        release_root = ROOT / 'applications/nfs-manager/1.3.4'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'nfs-manager' and record['application_version'] == '1.3.4'
        assert record['required_panel_features'] == ['nfs-site-archive-preflight-v1', 'nfs-fixed-service-entry-v1', 'nfs-native-client-config-v1', 'nfs-native-store-update-v1']
        assert record['panel_version'] == '0.1.0-dev.744-c808candidate1'
        assert record['source_inputs_sha256'] == '1477392c30568aebe3611a992866f1eaf539520d9460975024d1b16d9bc8324f'
        assert sha((release_root / 'manifest.json').read_bytes()) == '972affddb8f75fd3378740a6ee12a55d0ff0e7cf932c238f2439575084f74ae4'
    elif ftp[0]['version'] == '1.0.54-compat10':
        release_root = ROOT / 'applications/pure-ftpd/1.0.54-compat10'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'pure-ftpd' and record['application_version'] == '1.0.54-compat10'
        assert record['required_panel_features'] == ['pure-ftpd-transfer-history-v1', 'pure-ftpd-confined-build-v1', 'pure-ftpd-account-workspace-v1']
        assert record['panel_version'] == '0.1.0-dev.743-c808candidate1'
        assert record['source_inputs_sha256'] == '633587ffc61b2da8bda4f1737fc261a6b111e82d8e4a920b8e1390d9f71cb5b5'
        assert sha((release_root / 'manifest.json').read_bytes()) == '7f6fdc95c3110cb4de2f6d0b74e56810872470343e42f9f36241687c51182b58'
    elif nfs[0]['version'] == '1.3.3':
        release_root = ROOT / 'applications/nfs-manager/1.3.3'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'nfs-manager' and record['application_version'] == '1.3.3'
        assert record['required_panel_features'] == ['nfs-site-archive-preflight-v1', 'nfs-fixed-service-entry-v1', 'nfs-native-client-config-v1']
        assert record['panel_version'] == '0.1.0-dev.743-c808candidate1'
        assert record['source_inputs_sha256'] == '633587ffc61b2da8bda4f1737fc261a6b111e82d8e4a920b8e1390d9f71cb5b5'
    elif ftp[0]['version'] == '1.0.54-compat9':
        release_root = ROOT / 'applications/pure-ftpd/1.0.54-compat9'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'pure-ftpd' and record['application_version'] == ftp[0]['version']
        assert record['required_panel_features'] == ['pure-ftpd-transfer-history-v1','pure-ftpd-confined-build-v1']
        assert record['panel_version'] == '0.1.0-dev.738-c808candidate3'
        assert record['source_inputs_sha256'] == 'e102d4386df6bab68fb8d66604529380d05ad989185652c56cbbd6dfe1cda6cc'
    else:
        release_root = ROOT / 'applications/daily-report/1.4.2'
        record = json.loads((release_root / 'release.json').read_bytes())
        assert record['application'] == 'daily-report' and record['application_version'] == '1.4.2'
        assert record['required_panel_features'] == ['daily-report-schedule-v1','daily-report-outbound-workspace-v1']
    assert record['programme_repository'] == REPOSITORY
    version = record['panel_version']
    assert re.fullmatch(r'0\.1\.0-dev\.[1-9][0-9]*-(?:m808|c808candidate[1-9][0-9]*)', version)
    assert record['programme_tag'] == 'v' + version
    assert record['official_programme_publisher_key_sha256'] == KEY_SHA
    key = release_root / 'panel-release-signing.pub'
    assert sha(key.read_bytes()) == KEY_SHA
    native, full = record['programme_archives'][arch], record['complete_source_archive']
    assert native['archive'] == 'panel-' + version + '-linux-' + arch + '.tar.gz'
    assert full['name'] == 'panel-' + version + '-source.tar.gz'
    assert native['inputs_sha256'] == full['inputs_sha256']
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
            prefix = source_archive.name[:-7]
            contents = members(archive, prefix, 10000, 256 * 1024 * 1024)
            for item in contents:
                relative = PurePosixPath(item.name).relative_to(prefix)
                if not relative.parts:
                    assert item.isdir()
                    continue
                dest = source.joinpath(*relative.parts)
                if item.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(item) as src, dest.open('xb') as out:
                        shutil.copyfileobj(src, out)
                    dest.chmod(item.mode)
        assert json.loads((source / 'SOURCE_INPUTS.json').read_bytes()) == index
        count = verify_source(source, index)
        assert count == full['source_files'] and count >= 4392
        observer = source / 'internal/appcatalog/current_active40_external_observer_test.go'
        with observer.open('xb') as out:
            out.write((ROOT / 'tests/current40-published-consumer-observer.go').read_bytes())
        verify_source(source, index, True)
        env = dict(os.environ, GOTOOLCHAIN='local', GOFLAGS='-p=2', GOMAXPROCS='2', CGO_ENABLED='0')
        result = subprocess.run([str(go), 'test', '-json', '-count=1', '-run', '^TestActiveFortySignedManifestABI$', '-ldflags=-X local/panel/internal/appcatalog.officialCatalogChannel=' + CHANNEL + '', './internal/appcatalog', '-args', '-active40-registry-root', str(PUBLICATION)], cwd=source, env=env, capture_output=True, timeout=600)
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        assert result.returncode == 0
        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert not any(e.get('Action') in ('skip', 'fail') for e in events)
        catalog = json.loads((PUBLICATION / 'dist/catalog-v1.json').read_bytes())
        expected = {'TestActiveFortySignedManifestABI'} | {'TestActiveFortySignedManifestABI/' + item['id'] for item in catalog['apps']}
        passed = [e['Test'] for e in events if e.get('Action') == 'pass' and e.get('Test')]
        assert len(catalog['apps']) == 40 and len(passed) == 41 and set(passed) == expected
        verify_source(source, index, True)
        print(json.dumps({'actual_native_linux_arch': arch, 'tests_passed': 41, 'skips': 0, 'source_files': count, 'signed_programme_source_inputs': index['inputs_sha256'], 'production_overlays': 0, 'normal_installation_accepted': False, 'all40_commercial': False}))


if __name__ == '__main__':
    main()
