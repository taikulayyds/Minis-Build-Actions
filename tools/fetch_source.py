#!/usr/bin/env python3
"""Generic SSH reader. No token, checkout hooks, submodules, or unpinned ref."""
import base64,hashlib,io,json,os,pathlib,re,shlex,subprocess,tarfile
HOST_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
HOST_FP='+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU'
REPO='git@github.com:taikulayyds/Minis-Build.git'
def need(ok,msg):
    if not ok: raise ValueError(msg)
def clean_env():
    e={k:os.environ[k] for k in ('PATH','HOME','TMPDIR','DEVELOPER_DIR','HOMEBREW_NO_AUTO_UPDATE','HOMEBREW_NO_INSTALL_CLEANUP') if k in os.environ}
    e.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0')
    return e
def valid_sha(sha):
    need(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full commit required')
def extract(blob,dest):
    """Only manifest-listed files from one project; never tar.extractall."""
    need(len(blob)<=32*1024*1024,'source bound')
    with tarfile.open(fileobj=io.BytesIO(blob),mode='r:') as t:
        members={}
        for m in t.getmembers():
            p=pathlib.PurePosixPath(m.name)
            need(not p.is_absolute() and '..' not in p.parts,'unsafe member')
            if m.isdir(): continue
            need(m.isfile() and m.name not in members,'special or duplicate member')
            members[m.name]=m
        need('SOURCE-MANIFEST.json' in members,'missing manifest')
        manifest=json.loads(t.extractfile(members['SOURCE-MANIFEST.json']).read())
        need(set(members)==set(manifest)|{'SOURCE-MANIFEST.json'},'manifest file set')
        total=0
        for name,rec in manifest.items():
            p=pathlib.PurePosixPath(name)
            need(not p.is_absolute() and '..' not in p.parts and p.parts and '.git' not in p.parts,'manifest path')
            m=members[name]; total+=m.size
            need(m.size==rec['size'] and total<=24*1024*1024,'manifest size')
            data=t.extractfile(m).read()
            need(hashlib.sha256(data).hexdigest()==rec['sha256'],'manifest hash')
            out=dest/name; out.parent.mkdir(parents=True,exist_ok=True); out.write_bytes(data); out.chmod(0o600)
        (dest/'SOURCE-MANIFEST.json').write_text(json.dumps(manifest,indent=2,sort_keys=True))
        return manifest

def fetch(work,sha,key):
    valid_sha(sha); need(key and len(key)<32768,'missing/oversize reader key')
    need(base64.b64encode(hashlib.sha256(base64.b64decode(HOST_KEY.split()[1])).digest()).decode().rstrip('=')==HOST_FP,'host key fingerprint')
    auth=work/'auth'; auth.mkdir(mode=0o700)
    identity=auth/'identity'; identity.write_text(key+'\n'); identity.chmod(0o600)
    hosts=auth/'known_hosts'; hosts.write_text('github.com '+HOST_KEY+'\n'); hosts.chmod(0o600)
    ssh=['ssh','-F',os.devnull,'-i',str(identity),'-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(hosts),'-o','GlobalKnownHostsFile='+os.devnull,'-o','HostKeyAlgorithms=ssh-ed25519','-o','ConnectTimeout=20']
    env=clean_env(); env['GIT_SSH_COMMAND']=shlex.join(ssh)
    repo=work/'git'; evidence=work/'evidence'
    def run(*args):
        p=subprocess.run(args,env=env,capture_output=True,timeout=180)
        with (evidence/'fetch.log').open('ab') as f: f.write(p.stderr)
        need(p.returncode==0,'pinned SSH fetch failed'); return p.stdout
    try:
        run('git','init','--template=',str(repo))
        run('git','-C',str(repo),'-c','core.hooksPath=/dev/null','fetch','--no-tags','--depth=1',REPO,sha)
        actual=run('git','-C',str(repo),'rev-parse','FETCH_HEAD^{commit}').decode().strip(); need(actual==sha,'commit identity')
        target=json.loads(run('git','-C',str(repo),'show',sha+':build-target.json'))
        subtree=target['subtree']; need(re.fullmatch(r'projects/[A-Za-z0-9_-]+',subtree) is not None,'project selector')
        blob=run('git','-C',str(repo),'archive','--format=tar',sha+':'+subtree)
        manifest=extract(blob,work/'source')
        (evidence/'source-manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True))
        (evidence/'source-identity.json').write_text(json.dumps({'sha':sha,'subtree':subtree},indent=2))
    finally:
        subprocess.run(['/bin/rm','-rf','--',str(auth),str(repo)],env=clean_env(),check=True,capture_output=True)
