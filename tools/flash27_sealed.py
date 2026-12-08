#!/usr/bin/env python3
"""Flash-only driver. Private source never reaches stdout or public artifacts.
Reuse the existing reviewed archive validator and SSH host pin, not its
build-target.json selector. Never modify the existing IslandGlass pipeline.
"""
import base64,hashlib,json,os,pathlib,re,shlex,shutil,subprocess,sys,tarfile,traceback
from fetch_source import HOST_KEY,HOST_FP,REPO,clean_env,need,valid_sha,extract
SUBTREE='projects/flash27'

def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def remove(p):
    # Explicit traversal avoids fd-stat/fts identity bugs on Minis bridged FS.
    # All callers pass dedicated 0700 paths, never caller-selected source trees.
    if p.is_symlink() or p.is_file():p.unlink()
    elif p.exists():
        for child in p.iterdir():remove(child)
        p.rmdir()
    need(not p.exists() and not p.is_symlink(),'transient cleanup failed')
def identity():
    sha=os.environ.get('SOURCE_SHA','');valid_sha(sha)
    ticket=os.environ.get('BUILD_TICKET','');need(re.fullmatch('[0-9a-f]{32}',ticket),'ticket')
    for k in ('GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT'):
        need(re.fullmatch('[1-9][0-9]*',os.environ.get(k,'')), 'run identity')
    builder=os.environ.get('GITHUB_SHA','');valid_sha(builder)
    return dict(source_sha=sha,subtree=SUBTREE,ticket=ticket,builder_sha=builder,
                run_id=os.environ['GITHUB_RUN_ID'],run_attempt=os.environ['GITHUB_RUN_ATTEMPT'])

def fetch_fixed(work,sha,key):
    valid_sha(sha);need(key and len(key)<32768,'reader key')
    need(base64.b64encode(hashlib.sha256(base64.b64decode(HOST_KEY.split()[1])).digest()).decode().rstrip('=')==HOST_FP,'host pin')
    auth=work/'auth';auth.mkdir(mode=0o700);repo=work/'git'
    keyfile=auth/'identity';keyfile.write_text(key+'\n');keyfile.chmod(0o600)
    hosts=auth/'known_hosts';hosts.write_text('github.com '+HOST_KEY+'\n')
    cmd=['ssh','-F',os.devnull,'-i',str(keyfile),'-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(hosts),'-o','GlobalKnownHostsFile='+os.devnull,'-o','HostKeyAlgorithms=ssh-ed25519','-o','ConnectTimeout=20']
    env=clean_env();env['GIT_SSH_COMMAND']=shlex.join(cmd)
    def run(*args):
        p=subprocess.run(args,env=env,capture_output=True,timeout=180)
        with (work/'evidence/fetch.log').open('ab') as f:f.write(p.stderr)
        need(p.returncode==0,'pinned fetch rejected');return p.stdout
    try:
        run('git','init','--template=',str(repo))
        run('git','-C',str(repo),'-c','core.hooksPath=/dev/null','fetch','--no-tags','--depth=1',REPO,sha)
        need(run('git','-C',str(repo),'rev-parse','FETCH_HEAD^{commit}').decode().strip()==sha,'commit identity')
        # Fixed selector: build-target.json is deliberately ignored.
        archive=run('git','-C',str(repo),'archive','--format=tar',sha+':'+SUBTREE)
        manifest=extract(archive,work/'source')
        need('ci/build.py' in manifest and 'INPUT-SHA256.json' in manifest,'Apple contract')
        (work/'evidence/source-manifest.json').write_text(json.dumps(manifest,sort_keys=True))
    finally:
        remove(auth);remove(repo)

def validate_output(out):
    result=json.loads((out/'RESULT.json').read_text())
    need(result['status']=='STATIC_APPLE_BUILD_PASS_NOT_DEVICE_TESTED' and result['sdk']=='18.5','Apple result gate')
    records=result['records'];need(set(records)=={'rootless','roothide'},'dual scheme')
    found=set()
    for scheme,rec in records.items():
        name=rec['file'];need(pathlib.PurePosixPath(name).name==name and name.endswith('_'+scheme+'.deb'),'deb name')
        p=out/name;need(p.is_file() and not p.is_symlink() and digest(p)==rec['sha256'] and p.stat().st_size==rec['size'],'deb hash')
        need(rec.get('device_tested') is False and set(rec['macho'])>={'Flash27.dylib','Flash27Media.dylib','Flash27Prefs'},'ABI records')
        if scheme=='rootless':need('Flash27RootlessShim.dylib' in rec['macho'],'rootless shim gate')
        for row in rec['macho'].values():
            need({x['subtype'] for x in row['macho']}=={'0x0','0x80000002'},'dual arch ABI gate')
            need(all(x['signature'] for x in row['macho']),'signature gate')
        need(bool(rec['macho']['Flash27Prefs']['objc_auth']),'authenticated ObjC gate')
        found.add(name)
    need({p.name for p in out.glob('*.deb')}==found,'exact deb set')

def seal(work,sealed,recipient):
    evidence=work/'evidence'
    # No links or special files may enter the encrypted archive either.
    files={}
    for p in evidence.rglob('*'):
        need(not p.is_symlink() and (p.is_file() or p.is_dir()),'evidence type')
        if p.is_file():files[p.relative_to(evidence).as_posix()]=digest(p)
    (evidence/'SHA256SUMS.json').write_text(json.dumps(files,sort_keys=True))
    plain=work/'evidence.tar'
    with tarfile.open(plain,'w') as t:t.add(evidence,arcname='evidence')
    sealed.mkdir(mode=0o700);dest=sealed/'evidence.tar.age'
    p=subprocess.run(['age','-r',recipient,'-o',str(dest),str(plain)],capture_output=True,timeout=180)
    need(p.returncode==0 and dest.stat().st_size>100,'sealing rejected')

def run():
    os.umask(0o077)
    work=pathlib.Path(os.environ['RUNNER_TEMP'])/'flash27-native'
    sealed=pathlib.Path(os.environ['GITHUB_WORKSPACE'])/'flash27-sealed'
    need(not work.exists() and not sealed.exists(),'stale directory')
    ident=identity();recipient=os.environ.get('AGE_RECIPIENT','')
    need(re.fullmatch('age1[0-9a-z]{58}',recipient),'age recipient')
    probe=subprocess.run(['age','-r',recipient],input=b'',capture_output=True)
    need(probe.returncode==0,'recipient checksum')
    work.mkdir(mode=0o700);evidence=work/'evidence';evidence.mkdir()
    passed=False;sealed_ok=False
    try:
        key=os.environ.pop('PRIVATE_SOURCE_SSH_KEY','')
        try:fetch_fixed(work,ident['source_sha'],key)
        finally:key=''
        env=clean_env()
        # HOME/TMPDIR are isolated. No token, SSH agent/key or Actions runtime secret.
        home=work/'home';home.mkdir();tmp=work/'tmp';tmp.mkdir()
        env.update(HOME=str(home),TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE='1',GITHUB_RUN_ID=ident['run_id'],GITHUB_RUN_ATTEMPT=ident['run_attempt'])
        with (evidence/'driver.log').open('wb') as log:
            p=subprocess.run([sys.executable,str(work/'source/ci/build.py')],cwd=work/'source',env=env,stdout=log,stderr=subprocess.STDOUT,timeout=1800)
        out=work/'source/out'
        if p.returncode==0:validate_output(out);passed=True
    except BaseException:
        (evidence/'pipeline-error.txt').write_text(traceback.format_exc())
    finally:
        try:
            out=work/'source/out'
            if out.is_dir():shutil.move(str(out),str(evidence/'out'))
            (evidence/'pipeline-result.json').write_text(json.dumps(dict(ident,passed=passed,device_tested=False),sort_keys=True))
            seal(work,sealed,recipient);sealed_ok=True
        except BaseException:remove(sealed)
        finally:
            os.environ.pop('PRIVATE_SOURCE_SSH_KEY',None);remove(work)
    print('Flash27 sealed evidence ready.' if sealed_ok else 'Flash27 no artifact: sealing unavailable.')
    return 0 if passed and sealed_ok else 1
if __name__=='__main__':
    try:sys.exit(run())
    except Exception:
        print('Flash27 rejected before private execution.',file=sys.stderr);sys.exit(1)
