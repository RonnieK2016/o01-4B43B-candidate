"""Offline-only Objective-C provenance correction for approved R1 evidence.

Do not invoke tools or rewrite R1 artifacts. All paths in hosted records are POSIX
identities mapped to read-only evidence bytes. The allowlist is based on reviewed
objective_c 9.6.4 source identities, not a reported command count.
"""
import pathlib, shlex, struct, re, zipfile, hashlib
import packaging_b42_r1 as p

EXPECTED_SOURCES = frozenset({
    'src/include/dart_api_dl.c',
    'src/objective_c.c',
    'src/input_stream_adapter.m',
    'src/objective_c.m',
    'src/observer.m',
    'src/ns_number.m',
    'src/protocol.m',
    'src/objective_c_bindings_generated.m',
})
SDK = '/Applications/Xcode_26.5.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator26.5.sdk'
TARGET = 'arm64-apple-ios-simulator'
LOCKED_OBJECTIVE_C_SHA = 'c965d264fd4b0b4dd402dce9d049b70656bf98d3ca108b9bc55d2544ceadbe5e'
require = p.require

def object_target(b):
    """Static thin ARM64 relocatable-object inspection (objects need no UUID/signature)."""
    require(len(b)>=32 and b[:4]==b'\xcf\xfa\xed\xfe','object is not thin Mach-O 64 LE')
    _,cpu,sub,typ,n,sz,flags,_=struct.unpack_from('<8I',b,0)
    require((cpu,sub,typ)==(p.CPU,0,1) and 32+sz<=len(b),'wrong object architecture/type/bounds')
    pos=32; build=[]; cmds=[]
    for _ in range(n):
        require(pos+8<=32+sz,'object command header bounds')
        cmd,size=struct.unpack_from('<II',b,pos)
        require(size>=8 and size%4==0 and pos+size<=32+sz,'object command bounds')
        cmds.append(cmd)
        if cmd==0x32:
            require(size>=24,'object build version bounds')
            build.append(list(struct.unpack_from('<III',b,pos+8)))
        pos+=size
    require(pos==32+sz and build==[[7,15<<16,(26<<16)|(5<<8)]]
            and not set(cmds)&{0x24,0x25,0x2f,0x30},'wrong/ambiguous object simulator target')
    return dict(cpu=cpu,subtype=sub,filetype=typ,build=build[0])

def source_inventory(inp,out,hash_record,capture,source_blobs):
    """Check entire recorded source dependency inventory, not just compilation inputs."""
    sizes=p.objective_dependency_inventory(out,hash_record)
    require(not capture['errors'] and set(capture['files'])==set(sizes)==set(source_blobs),'source capture coverage')
    root=pathlib.PurePosixPath(inp['package_root'])
    rel={}
    for n,b in source_blobs.items():
        q=pathlib.PurePosixPath(n).relative_to(root)
        require('..' not in q.parts and q.as_posix() not in rel,'source path ambiguity')
        require(len(b)==sizes[n] and p.sha(b)==capture['files'][n],'source size/hash mismatch '+str(q))
        rel[q.as_posix()]=dict(path=n,sha256=p.sha(b),size=len(b))
    require(EXPECTED_SOURCES=={n for n in rel if pathlib.PurePosixPath(n).suffix in ('.c','.m')},
            'locked Objective-C compilation source inventory mismatch')
    return rel

def verify_commands(inp,out,source_rows,object_blobs,stdout,identities):
    cfg,rawpath=p.hook_data(inp,out,'objective_c')
    root=pathlib.PurePosixPath(inp['package_root'])
    raw=pathlib.PurePosixPath(rawpath)
    require('..' not in raw.parts and raw.name=='objective_c.dylib','raw output identity')
    paths={n:str(raw.parent/'obj'/(n+'.o')) for n in EXPECTED_SOURCES}
    require(set(object_blobs)==set(paths.values()),'captured object inventory mismatch')
    cc=cfg['c_compiler']['cc']
    for k,name in [('cc','clang'),('ld','ld'),('ar','ar')]:
        t=identities[name]
        require(cfg['c_compiler'][k]==t['selected'] and t['before']==t['after']
                and bool(re.fullmatch('[0-9a-f]{64}',t['before']['sha256']))
                and t['before']['size']>0,'native executable identity mismatch '+k)
    base=['-isysroot',SDK,'-target',TARGET,'-mios-version-min=15']
    comp={}; link=None; argv=[]
    for line in stdout.splitlines():
        if 'Running: ' not in line: continue
        a=shlex.split(line.split('Running: ',1)[1]);argv.append(a)
        require(a and a[0]==cc,'unexpected compiler executable')
        if '-c' in a:
            require(link is None and a.count('-c')==1 and a.count('-o')==1,'ambiguous/late compilation command')
            i=a.index('-c');require(i+1<len(a),'compile missing source')
            src=pathlib.PurePosixPath(a[i+1]);relative=src.relative_to(root).as_posix()
            require(relative in EXPECTED_SOURCES and relative not in comp,'unexpected/duplicate source '+relative)
            require(relative in source_rows and source_rows[relative]['path']==str(src),'source capture mismatch')
            obj=paths[relative]
            language=['-x','objective-c','-fobjc-arc'] if src.suffix=='.m' else []
            expected=[cc]+base+language+['-c',str(root/relative),'-fpic','-gline-tables-only','-I','src','-o',obj]
            require(a==expected,'unexpected compile command/options/output '+relative)
            b=object_blobs[obj]
            comp[relative]=dict(source=source_rows[relative],object_path=obj,object_sha256=p.sha(b),object_size=len(b),object_target=object_target(b),command=a)
        else:
            require(link is None and set(comp)==EXPECTED_SOURCES,'missing sources before link or duplicate link')
            prefix=[cc,'-shared','-Wl,-encryptable','-undefined','dynamic_lookup']+base+['-framework','Foundation']
            require(a[:len(prefix)]==prefix and a[-2:]==['-o',rawpath],'unexpected link command/options/output')
            objs=a[len(prefix):-2]
            require(len(objs)==len(set(objs)) and set(objs)==set(paths.values()),'link object identity mismatch')
            link=a
    require(set(comp)==EXPECTED_SOURCES and link is not None,'incomplete compiler/link command inventory')
    return dict(sources=comp,link_command=link,compiler_commands=argv,raw_link_output=rawpath,
                source_count=len(comp),object_count=len(object_blobs),link_input_count=len(link[len(prefix):-2]))

def load_objective(e,workspace,rows,log,identities):
    records=e/'build-records'
    hooks=sorted((records/'app/.dart_tool/hooks_runner/objective_c').glob('*/input.json'))
    require(len(hooks)==1,'missing/ambiguous active Objective-C hook')
    ip=hooks[0];op=ip.with_name('output.json');inp,out=p.readj(ip),p.readj(op)
    cfg,rawpath=p.hook_data(inp,out,'objective_c')
    require(p.within_record(inp['out_file'],workspace,records)==op,'hook output path mismatch')
    require('Running build hooks for ios_arm64' in log and rawpath in log and str(pathlib.PurePosixPath(workspace)/ip.relative_to(records).as_posix()) in log,'hook invocation not correlated')
    rawfile=p.within_record(rawpath,workspace,records)
    shared=records/'app/.dart_tool/hooks_runner/shared/objective_c/build'
    require(rawfile.is_relative_to(shared) and rawfile.parent.parent==shared,'not active shared hook output')
    raw=p.parse(rawfile.read_bytes())
    interrel='app/build/ios/Debug-iphonesimulator/native_assets/objective_c.framework/objective_c'
    interfile=records/interrel;require(interfile.is_file(),'missing extensionless intermediate')
    mid=p.parse(interfile.read_bytes());final=rows[p.FRAMEWORKS['objective_c']]
    p.same_code(raw,mid,'objective_c raw->intermediate');p.same_code(mid,final,'objective_c intermediate->final')
    require(raw['install_name']==rawpath and mid['install_name']==final['install_name']=='@rpath/objective_c.framework/objective_c'
            and p.valid_pages(mid) and p.valid_pages(final),'transformed identity/signature')
    require(mid['sha256']==final['sha256'],'intermediate-to-final byte mismatch in reviewed R1')
    transformations=p.transformation_logs(log,rawpath,str(pathlib.PurePosixPath(workspace)/interrel),'objective_c')
    capture=p.readj(e/'objective-c-source-capture.json')
    root=pathlib.PurePosixPath(inp['package_root'])
    source_blobs={}
    for n in capture['files']:
        rel=pathlib.PurePosixPath(n).relative_to(root);require('..' not in rel.parts,'escaping source path')
        f=e/'objective-c-source'/rel.as_posix()
        require(f.is_file() and f.resolve().is_relative_to((e/'objective-c-source').resolve()),'missing/escaping source')
        source_blobs[n]=f.read_bytes()
    objroot=rawfile.parent/'obj'
    object_blobs={str(pathlib.PurePosixPath(workspace)/f.relative_to(records).as_posix()):f.read_bytes()
                  for f in objroot.rglob('*.o') if f.is_file() and not f.is_symlink()}
    return dict(inp=inp,out=out,hash_record=p.readj(ip.with_name('dependencies.dependencies_hash_file.json')),
                capture=capture,source_blobs=source_blobs,object_blobs=object_blobs,
                stdout=(ip.parent/'stdout.txt').read_text(),identities=identities,
                raw=raw,intermediate=mid,final=final,transformations=transformations,
                hook_input=ip.relative_to(records).as_posix(),hook_output=op.relative_to(records).as_posix(),
                raw_path=rawfile.relative_to(records).as_posix(),intermediate_path=interrel)

def verify_objective(context):
    s=source_inventory(context['inp'],context['out'],context['hash_record'],context['capture'],context['source_blobs'])
    cmd=verify_commands(context['inp'],context['out'],s,context['object_blobs'],context['stdout'],context['identities'])
    return dict(raw=context['raw'],intermediate=context['intermediate'],final=context['final'],
                intermediate_equals_final=True,transformations=context['transformations'],
                hook_input=context['hook_input'],hook_output=context['hook_output'],
                raw_path=context['raw_path'],intermediate_path=context['intermediate_path'],
                dependency_sources=s,**cmd)

def signing_replay(files,rows,signatures):
    expected=set(rows)|{'.'}|{n.rsplit('/',1)[0] for n in rows if '.framework/' in n}
    require(set(signatures)==expected,'signing scopes mismatch')
    has_seal='_CodeSignature/CodeResources' in files
    require(not has_seal and 'embedded.mobileprovision' not in files,'unexpected bundle signing configuration')
    scopes={n:p.signature_result(n,r['display'],r['verify'],rows,has_seal) for n,r in signatures.items()}
    require({n for n,s in scopes.items() if s.startswith('REVIEW_REQUIRED')}=={'.','Runner'},'unexpected signing review disposition')
    require(all(scopes[n]=='REVIEW_REQUIRED_LINKER_SIGNATURE_NO_BUNDLE_RESOURCE_SEAL' and signatures[n]['verify']['returncode']==1 for n in ('.','Runner')),'Runner limitation not preserved')
    correlations={}
    for n,r in rows.items():
        display=signatures[n]['display']['stderr']+'\n'+signatures[n]['display']['stdout']
        vals=re.findall(r'(?m)^CDHash=([0-9a-f]+)$',display)
        require(len(vals)==1 and vals[0] in {x['cdhash'] for x in r['signature']},'CDHash mismatch '+n)
        record=dict(cdhash=vals[0],pages=sum(x['matched'] for x in r['signature']),special_slots={})
        if '.framework/' in n:
            b=files[n]
            if r['fat']:b=b[r['fat']['offset']:r['fat']['offset']+r['fat']['size']]
            _,_,_,_,nc,sz,_,_=struct.unpack_from('<8I',b,0);pos=32;sigs=[]
            for _ in range(nc):
                cmd,size=struct.unpack_from('<II',b,pos)
                if cmd==0x1d:sigs.append(struct.unpack_from('<II',b,pos+8))
                pos+=size
            require(len(sigs)==1,'framework signature command')
            off,size=sigs[0];_,length,count=struct.unpack_from('>III',b,off);matched=0
            for i in range(count):
                _,delta=struct.unpack_from('>II',b,off+12+i*8);q=off+delta
                if struct.unpack_from('>I',b,q)[0]!=0xfade0c02:continue
                _,clen,ver,flags,hashoff,idoff,ns,nc,limit,hs,ht,plat,pg=struct.unpack_from('>9I4B',b,q)
                require(ht==2 and hs==32 and ns>=3 and hashoff>=3*hs,'unsupported framework special slot')
                for k,rel in ((1,'Info.plist'),(3,'_CodeSignature/CodeResources')):
                    f=n.rsplit('/',1)[0]+'/'+rel
                    require(hashlib.sha256(files[f]).digest()==b[q+hashoff-k*hs:q+hashoff-(k-1)*hs],'framework special slot mismatch '+f)
                    record['special_slots'][rel]=True
                matched+=1
            require(matched==len(r['signature']),'framework code directory count')
        correlations[n]=record
    return dict(scopes=scopes,code_directory_correlations=correlations,
                strict_pass=sum(s=='PASS_STRICT_ADHOC' for s in scopes.values()),
                strict_nonzero=['.','Runner'],bounded_classification='ACCEPTED_GA32NP_08_09',
                full_application_resource_seal_verified=False,apple_codesign_reexecuted=False)
