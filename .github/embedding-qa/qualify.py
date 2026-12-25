#!/usr/bin/env python3
"""Strict offline verifier for one native preparation. No provider, registry or GitHub client."""
import argparse, hashlib, json, os, pathlib, platform, re, secrets, shutil, subprocess, sys, tempfile, zipfile
P = pathlib.Path
SOURCE = '7da63bab5c626af8748907572b0b74fdd9cebb37'
BASE = 'docker-release-' + SOURCE + '-1'
SEAL = '05758a3d6bc9278bc982938ea416816477477077fbfb73f1527d64be39f22d0c'
AMD = 'b5959b8c184718506b0d5ec908ea8843b8f8b7373ba160fd7adfebf75bd72533'
INDEX = 'sha256:cb287a636fcdfcf36d704dcaf00303ec457e1d3607beb44b5373f2a89f91c7d4'
IMAGE = 'sha256:5a625f252814f34b4c0b27e43f267ad4014857d9c44b36803bdceba49486e049'
CONFIG = 'sha256:d120df53a157f6a6aa902d117be5861e8e94e2b66fe564c49fe6cbde3054fdbd'
PROBE = '34e42a5765e4f647bf1ba4b1609f71cc9fd5cb6a0b45974e3af79b441c8282fa'
BUILT = '2026-12-25T07:02:15.850Z'
REF = 'fr-meyer/openclaw/.github/workflows/docker-release-prepare.yml@refs/heads/validation/openai-embedding-256'
LABEL = 'org.opencontainers.image.'
def need(x, what):
    if not x:
        raise ValueError(what)
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()
def pin(path, size, sha):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size == size and digest(path) == sha, 'archive size or SHA-256 mismatch')
def seal_info(s):
    need(s['schemaVersion'] == 1 and s['repository'] == 'fr-meyer/openclaw' and
         s['sourceSha'] == s['toolingSha'] == SOURCE and s['tag'] == 'v2026.10.5' and
         s['version'] == '2026.10.5' and s['imageTagSuffix'] == '' and s['builtAt'] == BUILT and
         s['includeBrowser'] is True and s['artifactName'] == BASE, 'release identity')
    p = s['producer']
    need((p['runId'],p['runAttempt'],p['jobId'],p['jobName']) ==
         ('51743994699','1','159967759567','Seal prepared Docker images') and
         p['workflowSha'] == SOURCE and p['preparationWorkflowRef'] == p['workflowRef'] == REF, 'producer identity')
    arches = s['architectures']
    need([a['architecture'] for a in arches] == ['amd64','arm64'], 'architecture list')
    for arch in arches:
        need([i['variant'] for i in arch['images']] == ['default','browser'], 'variant list')
        for i in arch['images']:
            need(i['smoke'] == i['attestations'] == 'success', 'native proof')
    a = arches[0]['artifact']
    need((a['id'], a['sizeBytes'], a['name'], a['digest']) ==
         ('17833052674',1911468335,BASE+'-amd64','sha256:'+AMD),'AMD64 payload')
    item = arches[0]['images'][0]
    need((item['indexDigest'],item['imageDigest'],item['configDigest']) == (INDEX,IMAGE,CONFIG),'default image identity')
    return item

def read_seal(path):
    pin(path,1723,SEAL)
    with zipfile.ZipFile(path) as z:
        need(z.namelist() == ['manifest.json'], 'seal layout')
        return seal_info(json.loads(z.read('manifest.json')))

def check_labels(labels):
    need([labels[LABEL+k] for k in ('revision','version','created')] == [SOURCE,'2026.10.5',BUILT],'image source labels')

def copy_default(path, dst, item):
    pin(path,1911468335,AMD)
    # Recreate the default OCI layout from verified descriptors only. Never extract arbitrary names.
    with zipfile.ZipFile(path) as z:
        need(len(z.namelist()) == len(set(z.namelist())), 'duplicate ZIP members')
        dst.mkdir()
        (dst/'blobs/sha256').mkdir(parents=True)
        for name in ('oci-layout','index.json'):
            (dst/name).write_bytes(z.read('default/'+name))
        need(json.loads((dst/'oci-layout').read_bytes())['imageLayoutVersion']=='1.0.0','OCI layout')
        top=json.loads((dst/'index.json').read_bytes())['manifests']
        need(len(top)==1 and top[0]['digest']==INDEX,'top index')
        def blob(d, parse=False):
            sha=d['digest']
            need(re.fullmatch(r'sha256:[0-9a-f]{64}',sha), 'descriptor hash')
            name='blobs/sha256/'+sha[7:]
            out=dst/name
            if not out.exists():
                with z.open('default/'+name) as f, out.open('xb') as g:
                    shutil.copyfileobj(f,g,1024*1024)
                need(digest(out)==sha[7:], 'blob contents')
            need(out.stat().st_size==d['size'], 'descriptor byte count')
            return json.loads(out.read_bytes()) if parse else None
        index=blob(top[0],True)
        need(index['mediaType']=='application/vnd.oci.image.index.v1+json' and
             index['manifests']==item['manifests'],'sealed descriptor list')
        native=[]
        for d in index['manifests']:
            m=blob(d,True)
            blob(m['config'])
            for layer in m['layers']:
                blob(layer)
            plat=d.get('platform',{})
            if plat.get('os')=='linux' and plat.get('architecture')=='amd64':
                native.append(d['digest'])
                need(m['config']['digest']==CONFIG,'native config')
                c=blob(m['config'],True)
                need(c['architecture']=='amd64' and c['os']=='linux' and c['config']['User']=='node','platform/user')
                check_labels(c['config']['Labels'])
        need(native==[IMAGE], 'ambiguous platform selection')

def run_image(tmp, oci, script):
    need(platform.system()=='Linux' and platform.machine()=='x86_64','requires native Linux x86_64')
    need(P('/var/run/docker.sock').is_socket(), 'requires existing isolated local engine')
    env={'HOME':str(tmp),'PATH':'/usr/local/bin:/usr/bin:/bin','DOCKER_HOST':'unix:///var/run/docker.sock'}
    def call(*args, **kw):
        return subprocess.run(args,env=env,check=True,**kw)
    def read(*args):
        return call(*args,stdout=subprocess.PIPE,text=True).stdout.strip()
    need(read('docker','info','--format','{{.OSType}}/{{.Architecture}}') in ('linux/x86_64','linux/amd64'),'non-native engine')
    tag='openclaw-fixture:'+SOURCE[:12]+'-'+secrets.token_hex(6)
    print('Disposable local image tag '+tag,file=sys.stderr,flush=True)
    call('skopeo','--override-os','linux','--override-arch','amd64','copy',
         'oci:'+str(oci),'docker-daemon:'+tag,stdout=sys.stderr)
    c=json.loads(read('docker','image','inspect',tag))[0]
    need(c['Id']==CONFIG and c['Os']=='linux' and c['Architecture']=='amd64' and c['Config']['User']=='node','import identity')
    check_labels(c['Config']['Labels'])
    out=call('docker','run','--rm','--pull=never','--platform=linux/amd64','--network=none','--read-only',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--user=node','--workdir=/app',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777','--env=HOME=/tmp',
        '--env=QUALIFY_SOURCE='+SOURCE,'--entrypoint=/usr/local/bin/node','-i',CONFIG,
        '--no-warnings','-','--sealed',input=script,stdout=subprocess.PIPE)
    result=json.loads(out.stdout)
    need(result['result']=='PASS_SEALED_FIXTURE' and result['src']==SOURCE and result['model']=='text-embedding-3-small'
         and result['dims']==256 and result['documentSyncRequests']==result['externalProviderCalls']==0
         and result['nativeKnnQueries']==result['rejectedReindexes']==2 and result['retainedIndex'] is True,
         'fixture outcome')
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('seal',type=P)
    parser.add_argument('amd64',type=P,nargs='?')
    parser.add_argument('--run',action='store_true',help='Import only the verified default into a disposable local Docker daemon and run the offline probe')
    args=parser.parse_args()
    need(args.amd64 or not args.run,'AMD64 archive required')
    item=read_seal(args.seal)
    receipt={'result':'SEAL_ONLY','source':SOURCE,'run':'51743994699/1','seal':SEAL,'config':CONFIG}
    if args.amd64:
        with tempfile.TemporaryDirectory(prefix='oc-oci-') as td:
            tmp=P(td)
            copy_default(args.amd64,tmp/'default',item)
            receipt.update(result='OCI_VERIFIED_ONLY',index=INDEX,image=IMAGE,payload=AMD)
            if args.run:
                script=P(__file__).with_name('probe.cjs').read_bytes()
                need(hashlib.sha256(script).hexdigest()==PROBE,'probe digest')
                result=run_image(tmp,tmp/'default',script)
                receipt.update(result=result['result'],probe=PROBE,runtime=result)
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':
    main()
