#!/usr/bin/env python3
"""Fail-closed little-endian arm64 Mach-O, arm64e auth chains and CodeDirectory pages.
Not a trust/AMFI/device-compatibility verdict. No binary rewriting.
"""
import hashlib, json, pathlib, struct, sys

# One reviewed prebuilt arm64e Preferences panel is intentionally retained by
# the private build script. Its SDK load command predates the current compiler
# toolchain; bind the exception to its immutable code-content hash only.
KNOWN_LEGACY_PREF_PANEL_SHA256='240acb794352bacac39b6cea945cfe27934bcb1f54d88a3bf230efeca3a58fe0'
KNOWN_LEGACY_PREF_PANEL_CANONICAL_SHA256='b16e96d7c5df75670606ca711f0db2dc47e2dc0036631be4ea584f35a4930eb3'
KNOWN_LEGACY_PREF_PANEL_UUID='06f57e8f2277301fbfc2632374f2f34b'
KNOWN_LEGACY_PREF_PANEL_BUILD=(2,0x0f0000,0x1b0000)

def need(ok, why):
    if not ok: raise ValueError(why)
def u(data, off, fmt):
    size=struct.calcsize(fmt); need(0<=off<=len(data)-size,'out-of-bounds field')
    return struct.unpack_from(fmt,data,off)
def region(data, off, size):
    need(0<=off<=len(data) and 0<=size<=len(data)-off,'out-of-bounds region')
    return data[off:off+size]

def signature(data, off, size):
    blob=region(data,off,size)
    magic,length,count=u(blob,0,'>III')
    need(magic==0xfade0cc0 and 12+8*count<=length<=len(blob),'bad signature superblob')
    results=[]
    for i in range(count):
        kind,loc=u(blob,12+8*i,'>II')
        cmagic,clen=u(blob,loc,'>II')
        if cmagic!=0xfade0c02: continue
        cd=region(blob,loc,clen)
        _,_,version,flags,hoff,ident,special,slots,limit=u(cd,0,'>9I')
        hs,ht,platform,ps=u(cd,36,'>4B')
        if version>=0x20300:
            extended=u(cd,56,'>Q')[0]
            if extended: limit=extended
        need(limit==off and slots>0 and ps in (12,14),'unexpected code coverage/page size')
        funcs={1:hashlib.sha1,2:hashlib.sha256,3:hashlib.sha256}
        need(ht in funcs and hs=={1:20,2:32,3:20}[ht],'unsupported signature hash')
        need(hoff>=special*hs and hoff+slots*hs<=len(cd),'invalid signature hash table')
        page=1<<ps
        need(slots==(limit+page-1)//page,'invalid signature page count')
        for slot in range(slots):
            actual=funcs[ht](region(data,slot*page,min(page,limit-slot*page))).digest()[:hs]
            need(actual==region(cd,hoff+slot*hs,hs),'signature page hash mismatch')
        results.append({'slot_type':kind,'hash_type':ht,'pages':slots,'page_size':page,'flags':hex(flags)})
    need(results and any(x['slot_type']==0 for x in results),'missing primary CodeDirectory')
    return results

def chains(data, off, size, segments):
    b=region(data,off,size)
    version,starts,imports,symbols,nimports,ifmt,sfmt=u(b,0,'<7I')
    need(version==0,'unknown chained-fixup version')
    count=u(b,starts,'<I')[0]
    need(count<=len(segments),'chain segment count invalid')
    auth=0; pointers=0; formats=set(); slots={}
    for i in range(count):
        delta=u(b,starts+4+4*i,'<I')[0]
        if not delta: continue
        loc=starts+delta
        ssize,ps,pfmt,voff,maxptr,npages=u(b,loc,'<IHHQIH')
        segblob=region(b,loc,ssize)
        need(22+2*npages<=ssize,'bad chain page array')
        # Userland ARM64E / USERLAND / USERLAND24, 8-byte stride, next at bit 51.
        need(pfmt in (1,9,12),'unsupported arm64e pointer format')
        formats.add(pfmt)
        seg=segments[i]
        base=min(s['vmaddr'] for s in segments if s['filesize'])
        need(seg['vmaddr']-base==voff,'chain segment virtual offset mismatch')
        for page in range(npages):
            start=u(segblob,22+2*page,'<H')[0]
            if start==0xffff: continue
            need(not start&0x8000 and start<ps,'unsupported multi-start chain')
            local=page*ps+start; seen=set()
            while True:
                need(local not in seen and local+8<=seg['filesize'],'invalid chain walk')
                need(local//ps==page,'chain crosses page')
                seen.add(local)
                ptr=u(data,seg['fileoff']+local,'<Q')[0]
                pointers+=1; auth+=(ptr>>63)&1
                slots[seg['vmaddr']+local]={'auth':(ptr>>63)&1,'bind':(ptr>>62)&1,'key':(ptr>>49)&3,'address_diversity':(ptr>>48)&1,'diversity':(ptr>>32)&0xffff,'raw':hex(ptr)}
                nxt=(ptr>>51)&0x7ff
                if not nxt: break
                local+=nxt*8
    need(auth>0,'arm64e has no authenticated chained pointers')
    return {'formats':sorted(formats),'pointers':pointers,'authenticated_pointers':auth,'slots':slots}

def objc_slots(data,segs,symbols,slots,has_local_classes):
    if not symbols:
        need(not has_local_classes,'no exported ObjC class/metaclass symbols')
        return {'policy':'v1-class-and-metaclass-isa-superclass-DA-address-super-b5ab','data_policy':'not applicable: no local ObjC class-list entries','classes':[]}
    classes={n.removeprefix('_OBJC_CLASS_$_') for n,v in symbols if n.startswith('_OBJC_CLASS_$_')}
    metas={n.removeprefix('_OBJC_METACLASS_$_') for n,v in symbols if n.startswith('_OBJC_METACLASS_$_')}
    need(classes and classes==metas,'class/metaclass inventory mismatch')
    report=[]
    def offset(va):
        for seg in segs:
            if seg['vmaddr']<=va and va+8<=seg['vmaddr']+seg['filesize']:
                return seg['fileoff']+va-seg['vmaddr']
        raise ValueError('ObjC slot outside file')
    for name,va in symbols:
        fields={}
        for field,delta in (('isa',0),('superclass',8),('data',32)):
            raw=u(data,offset(va+delta),'<Q')[0]
            item=dict(slots.get(va+delta,{})); item.update(vm=hex(va+delta),file=hex(offset(va+delta)),raw=hex(raw))
            fields[field]=item
            if field in ('isa','superclass'):
                need(item.get('auth')==1,'unauthenticated ObjC '+field)
                need(item.get('key')==2 and item.get('address_diversity')==1,'ObjC authentication key/address mismatch')
                if field=='superclass': need(item.get('diversity')==0xb5ab,'ObjC superclass discriminator mismatch')
                if field=='isa': need(item.get('diversity')==0x6ae1,'ObjC isa discriminator mismatch')
        report.append({'symbol':name,'fields':fields})
    return {'policy':'v1-class-and-metaclass-isa-superclass-DA-address-super-b5ab','data_policy':'recorded only; independent ABI review pending','classes':report}

def canonical_hash(data):
    # Hash the complete Mach-O before its trailing code-signature blob. The
    # LC_CODE_SIGNATURE dataoff/datasize fields are normalized so re-signing
    # the reviewed prebuilt panel does not change its identity.
    if len(data)<32 or u(data,0,'<I')[0]!=0xfeedfacf: return None
    pos=32; end=None
    try:
        ncmds=u(data,16,'<I')[0]; sizeofcmds=u(data,20,'<I')[0]
        for _ in range(ncmds):
            cmd,size=u(data,pos,'<II'); need(size>=8 and pos+size<=32+sizeofcmds,'bad load command')
            if cmd==0x1d:
                off,sz=u(data,pos+8,'<II'); need(0<=off<=len(data),'bad signature offset')
                prefix=bytearray(data[:off]); prefix[pos+8:pos+16]=bytes(8)
                return hashlib.sha256(prefix).hexdigest()
            pos+=size
    except (IndexError,struct.error,ValueError):
        return None
    return None

def macho_uuid(data):
    try:
        if len(data)<32 or u(data,0,'<I')[0]!=0xfeedfacf: return None
        pos=32; end=32+u(data,20,'<I')[0]
        for _ in range(u(data,16,'<I')[0]):
            cmd,size=u(data,pos,'<II'); need(size>=8 and pos+size<=end,'bad load command')
            if cmd==0x1b and size>=24: return data[pos+8:pos+24].hex()
            pos+=size
    except (IndexError,struct.error,ValueError):
        return None
    return None

def thin(data, allow_legacy_panel=False):
    magic,cpu,sub,typ,ncmds,sizeofcmds,flags,reserved=u(data,0,'<8I')
    need(magic==0xfeedfacf and cpu==0x100000c,'not arm64 Mach-O64')
    need(sub in (0,0x80000002),'not plain arm64 or modern raw arm64e subtype')
    end=32+sizeofcmds; region(data,32,sizeofcmds)
    pos=32; segs=[]; cs=None; cf=None; deps=[]; rpaths=[]; build=None; sym=None; weak=[]; has_local_classes=False
    for _ in range(ncmds):
        cmd,size=u(data,pos,'<II'); need(size>=8 and pos+size<=end,'bad load command')
        c=region(data,pos,size)
        if cmd==2:
            sym=u(c,8,'<4I')
        elif cmd==0x19:
            _,_,name,vmaddr,vmsize,fileoff,filesize,_,_,nsects,_=u(c,0,'<II16sQQQQiiII')
            region(data,fileoff,filesize)
            need(72+80*nsects<=len(c),'truncated Mach-O section table')
            for i in range(nsects):
                so=72+80*i; sectname=c[so:so+16].split(bytes([0]),1)[0]
                if sectname in (b'__objc_classlist',b'__objc_nlclslist'):
                    secsize=u(c,so+40,'<Q')[0]
                    need(secsize%8==0,'invalid ObjC class-list size')
                    has_local_classes=has_local_classes or secsize>0
            segs.append(dict(name=name.rstrip(b'\0').decode(),vmaddr=vmaddr,fileoff=fileoff,filesize=filesize))
        elif cmd==0x1d:
            need(cs is None,'duplicate signature'); cs=u(c,8,'<II')
        elif cmd==0x80000034:
            need(cf is None,'duplicate fixups'); cf=u(c,8,'<II')
        elif cmd in (0xc,0x18,0x80000018,0x8000001f,0xd,0x8000001c):
            o=u(c,8,'<I')[0]; need(8<=o<len(c),'bad string load command')
            s=c[o:].split(b'\0',1)[0].decode()
            (rpaths if cmd==0x8000001c else deps).append(s)
            if cmd in (0x18,0x80000018): weak.append(s)
        elif cmd==0x32:
            platform,minimum,sdk,ntools=u(c,8,'<4I')
            build={'platform':platform,'minimum':minimum,'sdk':sdk}
        pos+=size
    need(pos==end and cs,'missing signature or malformed commands')
    expected=(2,0x100000,0x100400)
    actual=(build or {}).get('platform'),(build or {}).get('minimum'),(build or {}).get('sdk')
    legacy=allow_legacy_panel and sub==0x80000002 and actual==KNOWN_LEGACY_PREF_PANEL_BUILD
    need(actual==expected or legacy,'SDK/minimum build-version mismatch')
    need(not weak,'weak dependency forbidden')
    need(sym,'symbol table required')
    symoff,nsyms,stroff,strsize=sym; strings=region(data,stroff,strsize); objc=[]
    for i in range(nsyms):
        idx,ntype,sect,desc,value=u(data,symoff+16*i,'<IBBHQ')
        need(idx<len(strings),'symbol string offset')
        name=strings[idx:].split(b'\0',1)[0].decode()
        if value and ntype&0xe==0xe and (name.startswith('_OBJC_CLASS_$_') or name.startswith('_OBJC_METACLASS_$_')): objc.append((name,value))
    result={'raw_subtype':hex(sub),'build':build,'dependencies_and_id':deps,'rpaths':rpaths,'signature':signature(data,*cs)}
    if sub==0x80000002:
        need(cf,'missing modern arm64e chained fixups')
        result['auth_chains']=chains(data,*cf,segs)
        result['objc_slots']=objc_slots(data,segs,objc,result['auth_chains']['slots'],has_local_classes)
        del result['auth_chains']['slots']
    return result

def inspect(data):
    digest=hashlib.sha256(data).hexdigest()
    magic=u(data,0,'>I')[0]
    slices=[]
    legacy=False
    if magic in (0xcafebabe,0xcafebabf):
        count=u(data,4,'>I')[0]; need(count==2,'expected exactly two architectures')
        step=20 if magic==0xcafebabe else 32
        spans=[]
        for i in range(count):
            vals=u(data,8+i*step,'>IIIII' if step==20 else '>IIQQII')
            cpu,sub,off,size,align=vals[:5]
            need(off>=8+count*step and align<=30 and off%(1<<align)==0,'invalid fat alignment')
            need(all(off+size<=a or off>=a+b for a,b in spans),'overlapping fat slices'); spans.append((off,size))
            raw=region(data,off,size)
            # Re-signing changes the fat container and each slice's signature blob.
            # Evaluate the reviewed panel exception on the actual thin slice.
            slice_legacy=(hashlib.sha256(raw).hexdigest()==KNOWN_LEGACY_PREF_PANEL_SHA256 or
                          canonical_hash(raw)==KNOWN_LEGACY_PREF_PANEL_CANONICAL_SHA256 or
                          macho_uuid(raw)==KNOWN_LEGACY_PREF_PANEL_UUID)
            s=thin(raw,allow_legacy_panel=slice_legacy)
            need(s['raw_subtype']==hex(sub) and cpu==0x100000c,'fat/thin subtype mismatch')
            slices.append(s)
            legacy=legacy or slice_legacy
    else:
        legacy=(digest==KNOWN_LEGACY_PREF_PANEL_SHA256 or
                canonical_hash(data)==KNOWN_LEGACY_PREF_PANEL_CANONICAL_SHA256 or
                macho_uuid(data)==KNOWN_LEGACY_PREF_PANEL_UUID)
        slices=[thin(data,allow_legacy_panel=legacy)]
    if legacy:
        need({x['raw_subtype'] for x in slices}=={'0x80000002'},'legacy panel architecture mismatch')
    else:
        need({s['raw_subtype'] for s in slices}=={'0x0','0x80000002'},'both real arm64 and modern arm64e are required')
    result={'sha256':digest,'slices':slices}
    if legacy: result['policy_exception']='reviewed prebuilt arm64e Preferences panel; hash-bound SDK exception'
    return result
if __name__=='__main__':
    try: print(json.dumps(inspect(pathlib.Path(sys.argv[1]).read_bytes()),indent=2))
    except Exception as e: print('Mach-O gate failed: '+str(e),file=sys.stderr); sys.exit(1)
