"""Read-only static simulator packaging verification, no application execution."""
import hashlib,json,pathlib,struct,shlex,zipfile,stat,posixpath
from packaging_b42 import environment as old_environment, ASSET
RAW="1cd28d9f4f2be1d855945d44b68229d2fc7a6a0db4a3fd8e88d7f719cd3de0"
OVERRIDES={"FLUTTER_XCODE_ARCHS":"arm64","FLUTTER_XCODE_ONLY_ACTIVE_ARCH":"NO"}
def environment(env):
    old_environment(env)
    require(not set(env)&{"CODE_SIGNING_REQUIRED","CODE_SIGNING_IDENTITY","DEVELOPMENT_TEAM","PROVISIONING_PROFILE","PROVISIONING_PROFILE_SPECIFIER"},"ambient signing override")
    return dict(env,**OVERRIDES)
ASSETS={'sqlite3':ASSET,'objective_c':'package:objective_c/objective_c.dylib'}
FRAMEWORKS={n:f'Frameworks/{n}.framework/{n}' for n in ('App','Flutter','sqlite3','objective_c')}
MANDATORY={'Runner',*FRAMEWORKS.values()}
OPTIONAL=set()
CPU=0x100000c
MAGICS={bytes.fromhex(x) for x in ('feedface','cefaedfe','feedfacf','cffaedfe','cafebabe','bebafeca','cafebabf','bfbafeca')}
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def readj(p):return json.loads(p.read_text(encoding='utf-8'))
def macho(p):
    with p.open('rb') as f:return f.read(4) in MAGICS
def unpack(fmt,b,p):return struct.unpack_from(fmt,b,p)
def txt(b):return b.split(b'\0',1)[0].decode()
def pages(b,off,size):
    require(0<=off and 12<=size and off+size<=len(b),'signature bounds')
    magic,length,count=unpack('>III',b,off)
    require(magic==0xfade0cc0 and 12+8*count<=length<=size,'signature superblob')
    rows=[]
    for i in range(count):
        kind,d=unpack('>II',b,off+12+i*8);q=off+d
        require(d>=12+8*count and q+8<=off+length,'signature blob offset')
        cmagic,clen=unpack('>II',b,q);require(clen>=8 and q+clen<=off+length,'signature blob bounds')
        if cmagic!=0xfade0c02:continue
        require(clen>=44,'short code directory')
        _,_,ver,flags,hashoff,idoff,ns,nc,limit,hs,ht,plat,pg=unpack('>9I4B',b,q)
        funcs={1:(hashlib.sha1,20),2:(hashlib.sha256,32),3:(hashlib.sha256,20),4:(hashlib.sha384,48)}
        require(ht in funcs and hs==funcs[ht][1] and 0<pg<=20,'unsupported hash')
        require(0<limit<=off and nc==(limit+(1<<pg)-1)//(1<<pg),'unsupported code limit/page count')
        require(hashoff>=ns*hs and hashoff+nc*hs<=clen,'hash slot bounds')
        if ver>=0x20100:require(clen>=48 and unpack('>I',b,q+44)[0]==0,'unsupported scatter')
        good=sum(funcs[ht][0](b[j<<pg:min((j+1)<<pg,limit)]).digest()[:hs]==b[q+hashoff+j*hs:q+hashoff+(j+1)*hs] for j in range(nc))
        rows.append(dict(slot=kind,flags=flags,special_slots=ns,pages=nc,matched=good,hash_type=ht,cdhash=funcs[ht][0](b[q:q+clen]).hexdigest()[:40]))
    require(rows,'missing code directory');return rows
def parse(b):
    h=sha(b);fat=None
    if b[:4] in (b'\xca\xfe\xba\xbe',b'\xca\xfe\xba\xbf'):
        count=unpack('>I',b,4)[0];require(count==1,'not single slice')
        if b[:4]==b'\xca\xfe\xba\xbe':cpu,sub,off,size,align=unpack('>5I',b,8);header=28
        else:cpu,sub,off,size,align,_=unpack('>IIQQII',b,8);header=40
        require(cpu==CPU and sub==0 and off>=header and size>0 and off+size<=len(b) and align<=30 and off%(1<<align)==0,'invalid fat slice')
        fat=dict(slices=count,offset=off,size=size,align=align);b=b[off:off+size]
    require(b[:4]==b'\xcf\xfa\xed\xfe' and len(b)>=32,'not Mach-O 64 LE')
    _,cpu,sub,typ,n,sz,flags,_=unpack('<8I',b,0)
    require(cpu==CPU and sub==0 and 32+sz<=len(b),'not baseline ARM64 or bad command bounds')
    p=32;builds=[];sections={};deps=[];rpaths=[];ids=[];uuids=[];sigs=[];cmds=[]
    for _ in range(n):
        cmd,s=unpack('<II',b,p);require(s>=8 and s%4==0 and p+s<=32+sz,'invalid load command')
        cmds.append(cmd)
        def string():
            j=unpack('<I',b,p+8)[0];require(12<=j<s and b'\0' in b[p+j:p+s],'load string');return txt(b[p+j:p+s])
        if cmd==0x32:require(s>=24,'build command');builds.append(list(unpack('<III',b,p+8)))
        if cmd==0x1b:require(s==24,'UUID');uuids.append(b[p+8:p+24].hex())
        if cmd==0x19:
            require(s>=72,'segment');ns=unpack('<I',b,p+64)[0];require(72+80*ns<=s,'sections')
            for i in range(ns):
                q=p+72+i*80;sn=txt(b[q:q+16]);seg=txt(b[q+16:q+32]);addr,ss,off,align,rel,nrel,fl=unpack('<QQIIIII',b,q+32)
                if ss and fl&0xff not in (1,0xc,0x12):
                    key=seg+'/'+sn;require(off+ss<=len(b) and key not in sections,'section bounds or duplicate');sections[key]=dict(size=ss,sha256=sha(b[off:off+ss]))
        if cmd==0xd:ids.append(string())
        if cmd in (0xc,0x80000018,0x8000001f,0x80000023,0x20):deps.append(dict(cmd=cmd,name=string()))
        if cmd==0x8000001c:rpaths.append(string())
        if cmd==0x1d:sigs.append(unpack('<II',b,p+8))
        p+=s
    require(p==32+sz and len(builds)==1 and builds[0][0]==2 and 0<builds[0][1]<=15<<16,'wrong/ambiguous device platform or deployment')
    require(not any(x in cmds for x in (0x24,0x25,0x2f,0x30)) and len(uuids)==1 and len(ids)<=1 and len(sigs)<=1,'ambiguous metadata')
    return dict(sha256=h,fat=fat,cpu=cpu,subtype=sub,filetype=typ,build=builds[0],uuid=uuids[0],install_name=ids[0] if ids else None,sections=sections,dependencies=deps,rpaths=rpaths,signature=pages(b,*sigs[0]) if sigs else [])
def valid_pages(r):return bool(r['signature']) and all(x['pages']>0 and x['pages']==x['matched'] for x in r['signature'])
def same_code(a,b,label):
    for k in ('cpu','subtype','filetype','build','uuid','sections','dependencies','rpaths'):
        require(a[k]==b[k],f'{label}: changed {k}')
    require(bool(a['sections']),label+': empty section inventory')
def inventory(rows):
    require(MANDATORY<=set(rows),'missing mandatory '+str(sorted(MANDATORY-set(rows))))
    require(set(rows)<=MANDATORY|OPTIONAL,'unaccounted binary '+str(sorted(set(rows)-MANDATORY-OPTIONAL)))
    for n,r in rows.items():
        require(r['cpu']==CPU and r['subtype']==0 and r['build'][0]==2 and 0<r['build'][1]<=15<<16,'wrong target '+n)
        require(r['filetype']==(2 if n=='Runner' else 6),'wrong filetype '+n)
        if n in FRAMEWORKS.values():require(r['install_name']=='@rpath/'+n.removeprefix('Frameworks/'),'framework install name '+n)
        require(not r['signature'] or valid_pages(r),'invalid code pages '+n)
    require(rows['Runner']['install_name'] is None,'Runner ID')
    for n in ('Runner.debug.dylib','__preview.dylib'):
        if n in rows:require(rows[n]['install_name']=='@rpath/Runner.debug.dylib','debug dylib ID '+n)
def resolve_loads(rows):
    results=[]
    for n,r in rows.items():
        for d in r['dependencies']:
            v=d['name']
            if v.startswith(('/usr/lib/','/System/Library/')):
                results.append(dict(binary=n,dependency=v,scope='system external'));continue
            def expand(p):
                if p=='@executable_path' or p.startswith('@executable_path/'):return p.removeprefix('@executable_path').lstrip('/')
                if p=='@loader_path' or p.startswith('@loader_path/'):return posixpath.join(posixpath.dirname(n),p.removeprefix('@loader_path').lstrip('/'))
                return None
            candidates=[]
            if v.startswith('@rpath/'):
                for rp in r['rpaths']+rows['Runner']['rpaths']:
                    base=expand(rp)
                    if base is not None:candidates.append(posixpath.normpath(posixpath.join(base,v[7:])))
            else:
                x=expand(v)
                if x is not None:candidates.append(posixpath.normpath(x))
            hits=sorted(set(candidates)&set(rows));require(len(hits)==1,f'unresolved or ambiguous {n}: {v}')
            results.append(dict(binary=n,dependency=v,resolved=hits[0],scope='bundle static'))
    return results
def asset_manifest(data):
    expected={a:['absolute',f'@rpath/{n}.framework/{n}'] for n,a in ASSETS.items()}
    require(data.get('format-version')==[1,0,0] and data.get('native-assets')=={'ios_arm64':expected},'unexpected manifest target/asset/path')
def hook_data(inp,out,pkg):
    cfg=inp['config']['extensions']['code_assets']
    require(inp['package_name']==pkg and inp['package_root'].rstrip('/').endswith('/'+pkg+('-3.6.0' if pkg=='sqlite3' else '-9.6.4')),'hook package')
    require(cfg['target_os']=='ios' and cfg['target_architecture']=='arm64' and cfg['ios']=={'target_sdk':'iphoneos','target_version':15} and cfg['link_mode_preference']=='dynamic','hook target')
    require(inp['config']['build_asset_types']==['code_assets/code'] and inp['config']['linking_enabled'] is False,'hook config')
    if pkg=='sqlite3':require(inp['user_defines']['workspace_pubspec']['defines']['source']=='sqlite3','SQLite source')
    require(out['status']=='success' and len(out['assets'])==1,'hook output')
    asset=out['assets'][0];enc=asset['encoding']
    require(asset['type']=='code_assets/code' and enc['id']==ASSETS[pkg] and enc['link_mode']=={'type':'dynamic_loading_bundle'},'hook asset')
    require(pathlib.PurePosixPath(enc['file']).name==('libsqlite3.dylib' if pkg=='sqlite3' else 'objective_c.dylib'),'raw name')
    return cfg,enc['file']
def objective_dependency_inventory(out,hash_record):
    deps=out['dependencies']
    require(len(deps)==len(set(deps)) and bool(deps),'duplicate/missing Objective-C dependencies')
    entries=hash_record['file_system'];reported={x['path']:x['size'] for x in entries}
    raw=out['assets'][0]['encoding']['file']
    require(len(entries)==len(reported) and set(reported) in (set(deps),set(deps)|{raw}),'hook dependency inventory mismatch')
    return {n:reported[n] for n in deps}

def within_record(path,workspace,records):
    rel=pathlib.PurePosixPath(path).relative_to(pathlib.PurePosixPath(workspace));require('..' not in rel.parts,'escaping record')
    out=records.joinpath(*rel.parts);require(out.is_file() and out.resolve().is_relative_to(records.resolve()),'missing record '+str(rel));return out
def transformation_logs(log,raw,inter,pkg):
    lines=log.splitlines();groups={
     'lipo':[l for l in lines if 'executing: xcrun lipo -create' in l and raw in l and inter in l],
     'install_name':[l for l in lines if 'executing: xcrun install_name_tool -id @rpath/'+pkg+'.framework/'+pkg+' ' in l and inter in l],
     'sign':[l for l in lines if 'executing: xcrun codesign --force --sign -' in l and str(pathlib.PurePosixPath(inter).parent) in l],
     'embed':[l for l in lines if 'Copying native assets' in l and pkg in l and str(pathlib.PurePosixPath(inter).parent.parent) in l]}
    groups['dsym']=[l for l in lines if 'dsymutil' in l and inter in l]
    groups['strip']=[l for l in lines if 'strip' in l and inter in l]
    require(all(groups.values()),'missing transformation command '+str([k for k,v in groups.items() if not v]));return groups
def provenance(records,workspace,rows,log,pkg,identities):
    hooks=sorted((records/'app/.dart_tool/hooks_runner'/pkg).glob('*/input.json'))
    require(len(hooks)==1,'missing/ambiguous current hook '+pkg)
    ip=hooks[0];op=ip.with_name('output.json');inp,out=readj(ip),readj(op);cfg,rawpath=hook_data(inp,out,pkg)
    require(within_record(inp['out_file'],workspace,records)==op,'hook result path')
    require('Running build hooks for ios_arm64' in log and rawpath in log and str(pathlib.PurePosixPath(workspace)/ip.relative_to(records).as_posix()) in log,'hook invocation not correlated')
    rawfile=within_record(rawpath,workspace,records);require(rawfile.is_relative_to(records/'app/.dart_tool/hooks_runner/shared'/pkg),'not current hook output')
    raw=parse(rawfile.read_bytes())
    if pkg=='sqlite3':require(raw['sha256']==RAW and raw['install_name']=='@rpath/libsqlite3.dylib','published raw SHA or identity mismatch')
    interrel=f'app/build/ios/Release-iphoneos/native_assets/{pkg}.framework/{pkg}';interfile=records/interrel
    require(interfile.is_file(),'missing extensionless intermediate '+interrel)
    mid=parse(interfile.read_bytes());final=rows[FRAMEWORKS[pkg]]
    release_continuity(raw,mid,pkg+' raw->intermediate');same_code(mid,final,pkg+' intermediate->final')
    require(mid['install_name']==final['install_name']=='@rpath/'+pkg+'.framework/'+pkg and raw['install_name'] is not None and valid_pages(mid) and valid_pages(final),'transformed identity/signature')
    commands=transformation_logs(log,rawpath,str(pathlib.PurePosixPath(workspace)/interrel),pkg)
    result=dict(raw=raw,intermediate=mid,final=final,intermediate_equals_final=mid['sha256']==final['sha256'],commands=commands,hook_input=str(ip.relative_to(records)),hook_output=str(op.relative_to(records)),raw_path=str(rawfile.relative_to(records)),intermediate_path=interrel)
    for key,name in [('cc','clang'),('ld','ld'),('ar','ar')]:
        require(cfg['c_compiler'][key]==identities[name]['selected'] and identities[name]['before']==identities[name]['after'],'native tool identity '+key)
    if pkg=='objective_c':
        import objective_d43 as obj
        result['objective']=obj.verify(records,workspace,ip,inp,out,identities)
    dsym=interfile.parent.with_suffix('.framework.dSYM')/'Contents/Resources/DWARF'/pkg
    require(dsym.is_file(),'missing dSYM '+str(dsym))
    result['dsym_sha256']=digest(dsym)
    result['dsym_uuid']=dsym_uuid(dsym.read_bytes())
    require(result['dsym_uuid']==mid['uuid'],'dSYM UUID mismatch')
    return result
def signature_result(n,details,verify,rows,root_has_resources):
    r=rows['Runner'] if n=='.' else rows[n] if n in rows else rows[n+'/'+n.rsplit('/',1)[-1].removesuffix('.framework')]
    d=details['stdout']+'\n'+details['stderr'];v=verify['stdout']+'\n'+verify['stderr']
    require(not root_has_resources,'unexpected application resource seal')
    if not r['signature'] and details['returncode']==1 and verify['returncode']==1 and 'not signed at all' in d and 'not signed at all' in v:
        require(n not in (FRAMEWORKS['sqlite3'],FRAMEWORKS['objective_c'], 'Frameworks/sqlite3.framework','Frameworks/objective_c.framework'),'unsigned native asset')
        return 'REVIEW_REQUIRED_UNSIGNED_SCOPE'
    require(details['returncode']==0 and 'Signature=adhoc' in d and 'TeamIdentifier=not set' in d and valid_pages(r) and all(x['flags']&2 for x in r['signature']),'unexpected signing identity '+n)
    if verify['returncode']!=0:return 'REVIEW_REQUIRED_NONZERO_STRICT_SIGNATURE'
    return 'PASS_STRICT_ADHOC'

def release_continuity(a,b,label):
    for k in ('cpu','subtype','filetype','build','uuid','dependencies','rpaths'):
        require(a[k]==b[k],label+': changed '+k)
    require(bool(a['sections']) and bool(b['sections']),'empty sections')
    require({k:v for k,v in a['sections'].items() if not k.startswith('__DWARF/')}=={k:v for k,v in b['sections'].items() if not k.startswith('__DWARF/')},label+': unexplained retained section change')

def dsym_uuid(b):
    # dSYM may have no platform command; validate thin or single ARM64 slice and UUID.
    if b[:4]==bytes.fromhex('cafebabe'):
        require(unpack('>I',b,4)[0]==1,'dSYM slice count');cpu,sub,off,size,align=unpack('>5I',b,8);require(cpu==CPU and sub==0 and off+size<=len(b),'dSYM slice');b=b[off:off+size]
    require(b[:4]==bytes.fromhex('cffaedfe'),'dSYM magic');_,cpu,sub,typ,n,sz,_,_=unpack('<8I',b,0);require((cpu,sub,typ)==(CPU,0,10) and 32+sz<=len(b),'dSYM header')
    pos=32;ids=[]
    for _ in range(n):
        cmd,s=unpack('<II',b,pos);require(s>=8 and pos+s<=32+sz,'dSYM command')
        if cmd==0x1b:require(s==24,'dSYM UUID');ids.append(b[pos+8:pos+24].hex())
        pos+=s
    require(pos==32+sz and len(ids)==1,'dSYM UUID inventory');return ids[0]
def bundle_zip(path,appname,files):
    with zipfile.ZipFile(path) as z:
        names=[i.filename for i in z.infolist() if not i.is_dir()]
        require(len(names)==len(set(n.casefold() for n in names)) and z.testzip() is None and set(names)=={appname+'/'+n for n in files},'bundle zip membership/integrity')
        for n,r in files.items():
            i=z.getinfo(appname+'/'+n);b=z.read(i)
            if 'symlink' in r:require(stat.S_ISLNK(i.external_attr>>16) and b.decode()==r['symlink'],'symlink continuity '+n)
            else:require(not stat.S_ISLNK(i.external_attr>>16) and len(b)==r['size'] and sha(b)==r['sha256'],'bundle byte continuity '+n)
