"""Closed ET Open Web channel. Run from a private, provisioned publisher directory."""
import concurrent.futures
import argparse, base64, datetime, email.utils, email.parser, fcntl, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GIT = ROOT / 'mirror.git'
CHANNEL = 'et-open-web-bsd-v1'
PREFIX = 'dist/apps/network-threat-detection/rule-data/' + CHANNEL + '/'
REMOTE = 'https://github.com/yunzhanlin/yunzhan-apps.git'
SOURCE = 'https://rules.emergingthreats.net/open/suricata-8.0.7/emerging.rules.tar.gz'
FILES = ['BSD-License.txt', 'LICENSE', 'classification.config','et-open.rules','manifest.json','reference.config']
META = ['catalog-v1.json','catalog-v1.sig','catalog-v1.bundle.json']
DOMAIN = b'yunzhan-rulefeed-channel-v1\n'
PUB = '659ea4edcecaf23a586e2ff371616fde5f6ee7c219fb70fa978816e2b10acf75'
SSL = '/opt/homebrew/opt/openssl@3/bin/openssl'
ENGINE = '/opt/homebrew/opt/suricata/bin/suricata'
UTC = datetime.timezone.utc
HOUR = datetime.timedelta(hours=1)

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def run(*cmd, data=None, cwd=None):
    p = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       cwd=cwd, timeout=1260, check=False)
    if p.returncode:
        raise RuntimeError(f'{Path(cmd[0]).name} failed ({p.returncode})')
    return p.stdout

def git(*args, data=None):
    return run('/usr/bin/git','--git-dir', GIT, '-c','core.hooksPath=/dev/null',*args,data=data)

def get(head, name):
    return git('show',head+':'+PREFIX+name)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def utc(t):
    return t.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')

def parse(s):
    return datetime.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)

def validate(meta, pub, work):
    require(sha(pub.read_bytes())==PUB,'untrusted key')
    body, signature, bundle = [meta[n] for n in META]
    pair = json.loads(bundle)
    require(pair==dict(catalog=body.decode(),signature=signature.decode().strip()), 'split metadata')
    (work/'message').write_bytes(DOMAIN+body)
    (work/'sig').write_bytes(base64.b64decode(signature.strip(),validate=True))
    run(SSL,'pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',work/'message','-sigfile',work/'sig')
    obj=json.loads(body)
    require(obj['channel']==CHANNEL and obj['schema_version']==1 and type(obj['sequence']) is int and obj['sequence']>=6,'wrong channel')
    require(re.fullmatch('et-open-web-[0-9]{8}',obj['feed']['id']) and re.fullmatch('[a-f0-9]{64}',obj['feed']['manifest_sha256']),'wrong feed')
    require([a['name'] for a in obj['feed']['assets']]==FILES,'unexpected asset')
    require(datetime.timedelta(0)<parse(obj['expires_at'])-parse(obj['published_at'])<=72*HOUR,'invalid validity')
    return obj

def download(work, now):
    def fetch(url, name, limit, *extra):
        run('/usr/bin/curl','--disable','-fsS','--proto','=https','--connect-timeout','20',
            '--max-time','240','--retry','2','--max-filesize',str(limit),'-H','Cache-Control: no-cache',
            '-D',work/(name+'.headers'),'-o',work/name,*extra,url)
        content=(work/name).read_bytes()
        require(0<len(content)<=limit,'invalid download size')
        return content

    def headers(name):
        raw=(work/(name+'.headers')).read_text().strip().split('\n\n')[-1]
        return email.parser.Parser().parsestr(raw.split('\n',1)[1])

    md5=fetch(SOURCE+'.md5','digest',128).decode().strip()
    require(re.fullmatch('[0-9a-f]{32}',md5),'invalid upstream digest')
    fetch(SOURCE,'probe',1,'--range','0-0')
    hdr=headers('probe')
    match=re.fullmatch(r'bytes 0-0/(\d+)',hdr['Content-Range'] or '')
    etag=hdr['ETag']
    require(match and etag and re.fullmatch(r'"[a-zA-Z0-9._-]{1,128}"',etag),'invalid upstream version')
    size=int(match[1])
    require(0<size<=33554432,'invalid archive length')
    modified=email.utils.parsedate_to_datetime(hdr['Last-Modified'])
    require(-HOUR < now-modified <= 7*24*HOUR,'upstream age outside limits')
    block=1<<20
    def segment(job):
        name,start=job
        end=min(size,start+block)-1
        part=name+str(start)
        body=fetch(SOURCE,part,end-start+1,'--range',f'{start}-{end}','-H','If-Match: '+etag)
        h=headers(part)
        require(h['ETag']==etag and h['Content-Range']==f'bytes {start}-{end}/{size}' and
                h['Last-Modified']==hdr['Last-Modified'] and len(body)==end-start+1,'inconsistent segment')
        return body
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        def archive(name):
            return b''.join(pool.map(segment,[(name,i) for i in range(0,size,block)]))
        first=archive('a')
        second=archive('b')
    after=fetch(SOURCE+'.md5','final',128).decode().strip()
    require(after==md5 and sha(first)==sha(second) and hashlib.md5(first).hexdigest()==md5,
            f'archive mismatch sha256={sha(first)}/{sha(second)} md5={md5}/{hashlib.md5(first).hexdigest()}/{after}')
    (work/'rules.tgz').write_bytes(first)
    return sha(first),utc(modified)

def build(work, digest, old):
    output=run(ROOT/'rulefeed','-archive',work/'rules.tgz','-sha256',digest,
               '-categories','emerging-web_server,emerging-web_specific_apps',
               '-variables','HOME_NET,EXTERNAL_NET,HTTP_PORTS','-output-parent',work)
    folder=Path(json.loads(output)['private_directory']).resolve()
    require(folder.parent==work.resolve() and sorted(p.name for p in folder.iterdir())==FILES,'invalid files')
    assets={n:(folder/n).read_bytes() for n in FILES}
    m=json.loads(assets['manifest.json'])
    require(m['source_sha256']==digest and m['source_url']==SOURCE and m['engine_major']==8,'invalid origin')
    require(m['categories']==['emerging-web_server','emerging-web_specific_apps'] and 0<m['enabled_rule_count']<=2048,'bad scope')
    for item in old['feed']['assets'][:2]:
        require(sha(assets[item['name']])==item['sha256'],'license changed')
    require(b'Suricata version 8.' in run(ENGINE,'-V'),'engine major changed')
    (folder/'threshold.config').touch()
    run(ENGINE,'-T','--init-errors-fatal','--strict-rule-keywords','--set','outputs.0.eve-log.enabled=no',
        '-l',folder,'-c',ROOT/'syntax.yaml',cwd=folder)
    require(all((folder/n).read_bytes()==v for n,v in assets.items()),'validation changed data')
    return assets,m['enabled_rule_count']

def candidate(old, assets, now, renew=False):
    published=parse(old['published_at'])
    require(now>=published,'clock rollback')
    digest=sha(assets['manifest.json'])
    if digest==old['feed']['manifest_sha256'] and now-published<24*HOUR and not renew:
        return None
    fid=now.strftime('et-open-web-%Y%m%d')
    require(fid>=old['feed']['id'],'date rollback')
    items=[dict(name=n,sha256=sha(assets[n]),bytes=len(assets[n])) for n in FILES]
    return dict(schema_version=1,channel=CHANNEL,sequence=old['sequence']+1,published_at=utc(now),
                expires_at=utc(now+72*HOUR),feed=dict(id=fid,manifest_sha256=digest,assets=items))

def sign(obj, work, pub):
    key=Path(os.environ['YZ_IDS_KEY'])
    require(key.is_file() and not key.is_symlink() and key.stat().st_uid==os.getuid() and not key.stat().st_mode&0o077,'key permissions')
    require(run(SSL,'pkey','-in',key,'-pubout')==pub.read_bytes(),'wrong signer')
    body=json.dumps(obj,indent=2)+'\n'
    (work/'message').write_bytes(DOMAIN+body.encode())
    raw=run(SSL,'pkeyutl','-sign','-rawin','-inkey',key,'-in',work/'message')
    sig=base64.b64encode(raw).decode()
    bundle=json.dumps(dict(catalog=body,signature=sig),separators=(',',':'))+'\n'
    meta=dict(zip(META,[body.encode(),(sig+'\n').encode(),bundle.encode()]))
    require(validate(meta,pub,work)==obj,'invalid new signature')
    return meta

def commit(head, changes, seq):
    git('read-tree',head)
    for name,data in changes.items():
        path=PREFIX+name
        if name not in META and git('ls-tree',head,'--',path):
            require(get(head,name)==data,'immutable history conflict')
            continue
        oid=git('hash-object','-w','--stdin',data=data).decode().strip()
        git('update-index','--add','--cacheinfo','100644',oid,path)
    tree=git('write-tree').decode().strip()
    rev=git('commit-tree',tree,'-p',head,'-m',f'ET Open Web 规则通道第 {seq} 期').decode().strip()
    diff=git('diff','--name-only',head,rev).decode().splitlines()
    require(6<=len(diff)<=12 and all(p in {PREFIX+n for n in changes} for p in diff),'unrelated change')
    for name,body in changes.items():
        require(get(rev,name)==body,'staging mismatch')
    return rev

def refresh(mode):
    now=datetime.datetime.now(UTC).replace(microsecond=0)
    pub=ROOT/'catalog-v1.pub.pem'
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        work=Path(tmp)
        git('fetch','--no-tags',REMOTE,'refs/heads/main')
        head=git('rev-parse','FETCH_HEAD').decode().strip()
        git('merge-base','--is-ancestor','refs/heads/verified',head)
        prev={name:get(head,name) for name in META}
        old=validate(prev,pub,work)
        require(git('show',head+':signatures/catalog-v1.pub.pem')==pub.read_bytes(),'repository key changed')
        digest,modified=download(work,now)
        assets,count=build(work,digest,old)
        state=ROOT/'status.json'
        if state.exists():
            last=json.loads(state.read_text())
            require(old['sequence']>=last['sequence'] and modified>=last['upstream'],'rollback')
        obj=candidate(old,assets,now,mode=='renew')
        status=dict(checked=utc(now),upstream=modified,source_sha256=digest,count=count)
        if obj and mode!='check':
            meta=sign(obj,work,pub)
            feed=obj['feed']
            path='feeds/'+feed['id']+'/'+feed['manifest_sha256']+'/'
            changes={path+k:v for k,v in assets.items()}
            changes.update({'history/sequence-'+str(old['sequence'])+'/'+n:v for n,v in prev.items()})
            changes.update(meta)
            rev=commit(head,changes,obj['sequence'])
            git('push',REMOTE,rev+':refs/heads/main')
            git('fetch','--no-tags',REMOTE,'refs/heads/main')
            git('merge-base','--is-ancestor',rev,'FETCH_HEAD')
            head,old=rev,obj
            status['published']=True
        elif obj:
            status['pending']=True
        status.update(sequence=old['sequence'],expires_at=old['expires_at'],commit=head)
        if mode!='check':
            git('update-ref','refs/heads/verified',head)
            (work/'status').write_text(json.dumps(status)+'\n')
            os.replace(work/'status',state)
        print(json.dumps(status),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=['check','publish','renew'])
    os.umask(0o077)
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        refresh(parser.parse_args().mode)
