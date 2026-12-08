#!/usr/bin/env python3
"""All private stdout/stderr remains in a transient directory, then age sealed."""
import hashlib,json,os,pathlib,re,shutil,subprocess,sys,tarfile,traceback
from fetch_source import fetch,clean_env,need,valid_sha

def run():
    os.umask(0o077)
    work=pathlib.Path(os.environ['RUNNER_TEMP'])/'sealed-build'
    sealed=pathlib.Path(os.environ['GITHUB_WORKSPACE'])/'sealed'
    need(not work.exists() and not sealed.exists(),'stale work directory')
    work.mkdir(mode=0o700); evidence=work/'evidence'; evidence.mkdir()
    recipient=os.environ.get('AGE_RECIPIENT',''); sha=os.environ.get('SOURCE_SHA',''); scheme=os.environ.get('SCHEME','')
    ok=False; sealed_ok=False
    try:
        valid_sha(sha); need(scheme in ('rootless','roothide'),'scheme')
        need(re.fullmatch('age1[0-9a-z]{58}',recipient) is not None,'native age recipient required')
        # age itself checks the Bech32 checksum before any private fetch.
        probe=subprocess.run(['age','-r',recipient],input=b'',capture_output=True)
        need(probe.returncode==0,'invalid recipient checksum')
        key=os.environ.pop('PRIVATE_SOURCE_SSH_KEY','')
        try: fetch(work,sha,key)
        finally: key=''
        env=clean_env(); env.update(SCHEME=scheme,BUILD_ROOT=str(work),BUILDER_TOOLS=str(pathlib.Path(__file__).resolve().parent),PYTHONDONTWRITEBYTECODE='1')
        # No GitHub token, SSH key, agent, or public workflow credentials inherited.
        with (evidence/'driver.log').open('wb') as log:
            p=subprocess.run([sys.executable,str(work/'source/ci/build.py')],cwd=work/'source',env=env,stdout=log,stderr=subprocess.STDOUT,timeout=2100)
        need(p.returncode==0,'private build rejected')
        ok=True
    except BaseException:
        (evidence/'pipeline-error.txt').write_text(traceback.format_exc())
    finally:
        try:
            (evidence/'pipeline-result.json').write_text(json.dumps({'passed':ok,'scheme':scheme,'source_sha':sha,'run_id':os.environ.get('GITHUB_RUN_ID'),'run_attempt':os.environ.get('GITHUB_RUN_ATTEMPT'),'builder_sha':os.environ.get('GITHUB_SHA'),'not_device_validated':True},indent=2))
            hashes={str(p.relative_to(evidence)):hashlib.sha256(p.read_bytes()).hexdigest() for p in evidence.rglob('*') if p.is_file()}
            (evidence/'SHA256SUMS.json').write_text(json.dumps(hashes,indent=2,sort_keys=True))
            plain=work/'evidence.tar'
            with tarfile.open(plain,'w') as t: t.add(evidence,arcname='evidence',recursive=True)
            sealed.mkdir(mode=0o700)
            dest=sealed/'evidence.tar.age'
            p=subprocess.run(['age','-r',recipient,'-o',str(dest),str(plain)],capture_output=True)
            need(p.returncode==0 and dest.is_file() and dest.stat().st_size>100,'encryption failed')
            sealed_ok=True
        except BaseException:
            shutil.rmtree(sealed,ignore_errors=True)
        finally:
            os.environ.pop('PRIVATE_SOURCE_SSH_KEY',None)
            subprocess.run(['/bin/rm','-rf','--',str(work)],env=clean_env(),check=True,capture_output=True)
    print('Sealed evidence ready.' if sealed_ok else 'No artifact: sealing unavailable.')
    return 0 if ok and sealed_ok else 1
if __name__=='__main__':
    try: sys.exit(run())
    except Exception:
        print('Builder rejected before private execution.',file=sys.stderr); sys.exit(1)
