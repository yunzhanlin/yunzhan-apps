import datetime, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import refresh as f

class Channel(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.work=Path(d.name)
        self.key=self.work/'key'
        f.run(f.SSL,'genpkey','-algorithm','ed25519','-out',self.key)
        self.pub=self.work/'public'
        self.pub.write_bytes(f.run(f.SSL,'pkey','-in',self.key,'-pubout'))
        for p in [patch.object(f,'PUB',f.sha(self.pub.read_bytes())),patch.dict(os.environ,YZ_IDS_KEY=str(self.key))]:
            p.start()
            self.addCleanup(p.stop)
        self.assets={name:name.encode() for name in f.FILES}
        self.t=datetime.datetime(2026,12,16,9,tzinfo=f.UTC)
        self.old=f.candidate(dict(sequence=5,published_at='2026-12-15T08:00:00Z',feed=dict(id='et-open-web-20261215',manifest_sha256='')),self.assets,self.t)
    def test_renewal(self):
        self.assertIsNone(f.candidate(self.old,self.assets,self.t+23*f.HOUR))
        next_feed=f.candidate(self.old,self.assets,self.t+24*f.HOUR)
        self.assertEqual(next_feed['sequence'],7)
        self.assertEqual(next_feed['expires_at'],'2026-12-20T09:00:00Z')
        self.assertEqual(next_feed['feed']['id'],'et-open-web-20261217')
        self.assertEqual(f.validate(f.sign(next_feed,self.work,self.pub),self.pub,self.work),next_feed)
    def test_new_archive(self):
        self.assets['manifest.json']=b'new'
        self.assertEqual(f.candidate(self.old,self.assets,self.t+f.HOUR)['sequence'],7)
    def test_reject_wrong_signature_and_split_metadata(self):
        meta=f.sign(self.old,self.work,self.pub)
        for name in f.META:
            broken=meta.copy()
            broken[name]=b'X'+broken[name][1:]
            with self.assertRaises((ValueError,RuntimeError)):
                f.validate(broken,self.pub,self.work)
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            f.sign(self.old,self.work,self.pub)
    def test_clock_and_lifetime(self):
        with self.assertRaises(ValueError):
            f.candidate(self.old,self.assets,self.t-f.HOUR)
        self.old['expires_at']=f.utc(self.t+73*f.HOUR)
        with self.assertRaises(ValueError):
            f.sign(self.old,self.work,self.pub)
    def test_inconsistent_archive(self):
        def fake(*args,**kwargs):
            path=Path(args[args.index('-o')+1])
            if path.name in ('digest','final'):
                path.write_bytes(b'0'*32)
                return
            path.write_bytes(b'b' if path.name=='b0' else b'a')
            Path(str(path)+'.headers').write_text('HTTP/2 206\ncontent-range: bytes 0-0/1\netag: "version"\nlast-modified: Wed, 16 Dec 2026 07:00:00 GMT\n')
        with patch.object(f,'run',fake),self.assertRaisesRegex(ValueError,'archive mismatch'):
            f.download(self.work,self.t)

if __name__=='__main__':
    unittest.main()
