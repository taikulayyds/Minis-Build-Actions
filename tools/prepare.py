#!/usr/bin/env python3
"""Pinned public dependencies; SDK contents unmodified, metadata checked as 16.4."""
import json,pathlib,plistlib,subprocess
PINS={
 'rootless':('theos/theos','8167f59de02fd32cf45b16bfcb1330dfa5c9974c'),
 'roothide':('roothide/theos','958fea4f779943505b15b93c88bb4db8d97b346d'),
 'sdk':('theos/sdks','0222fd5413cf4b9af096f37b4621afa2688572f7')}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sdk_metadata(sdk):
    a=plistlib.loads((sdk/'SDKSettings.plist').read_bytes()); b=json.loads((sdk/'SDKSettings.json').read_text())
    for x in (a,b):
        need(x.get('Version')=='16.4' and x.get('CanonicalName')=='iphoneos16.4','SDK metadata mismatch')
        need(x.get('SupportedTargets',{}).get('iphoneos',{}).get('LLVMTargetTripleSys')=='ios','SDK platform mismatch')
    return {'actual_version':'16.4','upstream_directory':sdk.name,'metadata_not_rewritten':True,'plist':a,'json':b}
def prepare(root,scheme,runner):
    def clone(key):
        repo,sha=PINS[key]; dest=root/key
        runner(['git','init','--template=',str(dest)],key+'-init')
        runner(['git','-C',str(dest),'fetch','--no-tags','--depth=1','https://github.com/'+repo+'.git',sha],key+'-fetch')
        runner(['git','-C',str(dest),'-c','core.hooksPath=/dev/null','checkout','--detach','FETCH_HEAD'],key+'-checkout')
        need(runner(['git','-C',str(dest),'rev-parse','HEAD'],key+'-identity').decode().strip()==sha,'dependency commit')
        return dest
    theos=clone(scheme)
    runner(['git','-C',str(theos),'submodule','update','--init','--depth=1','vendor/include','vendor/lib','vendor/dm.pl'],scheme+'-submodules')
    status=runner(['git','-C',str(theos),'submodule','status','--','vendor/include','vendor/lib','vendor/dm.pl'],scheme+'-gitlinks').decode()
    need(all(not line or line[0]==' ' for line in status.splitlines()),'uninitialized or modified gitlink')
    sdkrepo=clone('sdk'); sdk=sdkrepo/'iPhoneOS16.5.sdk'
    truth=sdk_metadata(sdk)
    (root/'evidence/dependencies.json').write_text(json.dumps({'pins':{k:v for k,v in PINS.items() if k in (scheme,'sdk')},'submodules':status,'sdk':truth},indent=2))
    return theos,sdk
