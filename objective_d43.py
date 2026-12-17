"""Offline-only Objective-C provenance correction for approved R1 evidence.

Do not invoke tools or rewrite R1 artifacts. All paths in hosted records are POSIX
identities mapped to read-only evidence bytes. The allowlist is based on reviewed
objective_c 9.6.4 source identities, not a reported command count.
"""
import pathlib, shlex, struct, re, zipfile, hashlib
import packaging_d43 as p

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
SDK = '/Applications/Xcode_26.5.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk'
TARGET = 'arm64-apple-ios'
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
    require(pos==32+sz and build==[[2,15<<16,(26<<16)|(5<<8)]]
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

def verify(records,workspace,ip,inp,out,identities):
    sizes=p.objective_dependency_inventory(out,p.readj(ip.with_name('dependencies.dependencies_hash_file.json')))
    e=records.parent; capture=p.readj(e/'objective-c-source-capture.json');root=pathlib.PurePosixPath(inp['package_root'])
    blobs={n:(e/'objective-c-source'/pathlib.PurePosixPath(n).relative_to(root)).read_bytes() for n in sizes}
    sources=source_inventory(inp,out,p.readj(ip.with_name('dependencies.dependencies_hash_file.json')),capture,blobs)
    _,raw=p.hook_data(inp,out,'objective_c');parent=pathlib.PurePosixPath(raw).parent/'obj'
    objects={str(pathlib.PurePosixPath(workspace)/f.relative_to(records).as_posix()):f.read_bytes() for f in p.within_record(raw,workspace,records).parent.joinpath('obj').rglob('*.o')}
    return verify_commands(inp,out,sources,objects,ip.with_name('stdout.txt').read_text(),identities)
