import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('published40', Path(__file__).resolve().parents[1] / 'tools/run-published40-abi-ci.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PublishedSourceTests(unittest.TestCase):
    def archive(self, names):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode='w') as archive:
            for name, kind in names:
                entry = tarfile.TarInfo(name)
                entry.mode = 0o644
                entry.type = kind
                if kind == tarfile.SYMTYPE:
                    entry.linkname = '/etc/passwd'
                archive.addfile(entry, io.BytesIO(b''))
        output.seek(0)
        return tarfile.open(fileobj=output)

    def test_closed_tar_members(self):
        with self.archive([('source/file.go', tarfile.REGTYPE)]) as archive:
            self.assertEqual(len(m.members(archive, 'source', 2, 100)), 1)
        for names in [[('/etc/passwd', tarfile.REGTYPE)], [('source/../outside', tarfile.REGTYPE)], [('source/file', tarfile.SYMTYPE)], [('other/file', tarfile.REGTYPE)], [('source/file', tarfile.REGTYPE)] * 2]:
            with self.subTest(names=names), self.archive(names) as archive, self.assertRaises(AssertionError):
                m.members(archive, 'source', 2, 100)

    def fixture(self, root):
        body = b'package source\n'
        (root / 'file.go').write_bytes(body)
        (root / 'file.go').chmod(0o644)
        (root / 'SOURCE_INPUTS.json').write_text('{}')
        return {'files': {'file.go': {'sha256': hashlib.sha256(body).hexdigest(), 'bytes': len(body), 'mode': 0o644}}}

    def test_complete_source_hash_and_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            index = self.fixture(root)
            self.assertEqual(m.verify_source(root, index), 1)
            (root / 'file.go').write_text('altered')
            with self.assertRaises(AssertionError):
                m.verify_source(root, index)
            index = self.fixture(root)
            (root / 'file.go').chmod(0o666)
            with self.assertRaises(AssertionError):
                m.verify_source(root, index)

    def test_extra_missing_and_linked_source_refuse(self):
        for mutation in ('extra', 'missing', 'link'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                index = self.fixture(root)
                if mutation == 'extra':
                    (root / 'unindexed.go').write_text('foreign')
                else:
                    (root / 'file.go').unlink()
                    if mutation == 'link':
                        (root / 'file.go').symlink_to('/etc/passwd')
                with self.assertRaises(AssertionError):
                    m.verify_source(root, index)

    def test_only_declared_external_observer_is_additional(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            index = self.fixture(root)
            folder = root / 'internal/appcatalog'
            folder.mkdir(parents=True)
            (folder / 'current_active40_external_observer_test.go').write_text('package appcatalog')
            with self.assertRaises(AssertionError):
                m.verify_source(root, index)
            self.assertEqual(m.verify_source(root, index, True), 1)
            (folder / 'production.go').write_text('package appcatalog')
            with self.assertRaises(AssertionError):
                m.verify_source(root, index, True)

    def test_fetch_refuses_foreign_origin_before_network(self):
        with tempfile.TemporaryDirectory() as temp:
            for url in ('http://github.com/yunzhanlin/yzpanel/releases/download/tag/file', 'https://example.org/file', 'https://github.com/other/panel/releases/download/tag/file'):
                with self.subTest(url=url), self.assertRaises(AssertionError):
                    m.fetch(url, Path(temp) / 'not-created', 100)
            self.assertEqual(list(Path(temp).iterdir()), [])
