import hashlib,json,os,pathlib,shutil,subprocess,sys,zipfile
R=pathlib.Path(__file__).resolve().parent; E=R/'evidence-4B41-R1'; W=R/'workspace-4B41-R1'; E.mkdir(exist_ok=False)
H=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
status={}; errors=[]
def dump(n,v): (E/n).write_text(json.dumps(v,indent=2),encoding='utf-8')
def run(n,args,cwd=R):
    try:
        r=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=900); (E/(n+'.txt')).write_bytes(r.stdout); status[n]=r.returncode; return r.returncode
    except Exception as ex: errors.append(n+': '+str(ex)); status[n]=-1; return -1
def git(*args):
    return subprocess.run(['git',*args],cwd=R,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout

def verify(phase):
    rows=[]
    for n,d in manifest.items():
        row={'path':n,'expected':d,'errors':[]}
        for kind in ('checkout','blob'):
            try:
                data=(R/n).read_bytes() if kind=='checkout' else git('cat-file','blob','HEAD:'+n)
                actual={'sha256':hashlib.sha256(data).hexdigest(),'size':len(data),'crlf':data.count(b'\r\n'),'lf':data.count(b'\n'),'lf_sha256':hashlib.sha256(data.replace(b'\r\n',b'\n')).hexdigest(),'missing':False}
                row[kind]=actual
                actual['normalized_match']=actual['lf_sha256']==d['lf_sha256']
                if actual['sha256']!=d['sha256']: row['errors'].append(kind+' mismatch')
            except Exception as ex:
                row[kind]={'missing':not (R/n).is_file() if kind=='checkout' else None,'error':str(ex)}; row['errors'].append(kind+' unavailable')
        try:
            attrs=git('check-attr','-z','text','filter','working-tree-encoding','ident','--',n).decode().split('\0')
            row['attributes']={attrs[i+1]:attrs[i+2] for i in range(0,len(attrs)-1,3)}
            if row['attributes'].get('text')!='unset' or any(row['attributes'].get(k) not in ('unset','unspecified') for k in ('filter','working-tree-encoding','ident')): row['errors'].append('unsafe attributes')
        except Exception as ex: row['errors'].append(str(ex))
        rows.append(row)
    dump('integrity-'+phase+'.json',rows)
    if any(r['errors'] for r in rows): raise RuntimeError('Git/input integrity failure: '+phase)
manifest=json.loads((R/'manifest-4B41-R1.json').read_text())
try:
    verify("before")
    if '--integrity-only' in sys.argv: raise SystemExit(0)
    for n,args in [('host',['uname','-a']),('os',['sw_vers']),('xcode',['xcodebuild','-version']),('developer',['xcode-select','-p']),('sdks',['xcodebuild','-showsdks']),('device-sdk',['xcrun','--sdk','iphoneos','--show-sdk-version']),('sim-sdk',['xcrun','--sdk','iphonesimulator','--show-sdk-version']),('simulators',['xcrun','simctl','list','-j']),('pods',['pod','--version']),('flutter',['flutter','--version','--machine']),('doctor',['flutter','doctor','-v'])]: run(n,args)
    b=json.loads((R/'baseline.json').read_text())['sdk']; actual=json.loads((E/'flutter.txt').read_text()); assert all(actual.get(k)==v for k,v in b.items()), 'Flutter identity mismatch'
    assert (E/'xcode.txt').read_text().splitlines()[:2]==['Xcode 26.5','Build version 17F42'], 'Xcode mismatch'
    assert os.uname().machine=='arm64' and all((E/(n+'.txt')).read_text().strip()=='26.5' for n in ['device-sdk','sim-sdk']), 'Host/SDK mismatch'
    W.mkdir(exist_ok=False); shutil.copytree(R/'app',W/'app'); shutil.copytree(R/'core',W/'core')
    before={str(f.relative_to(W)):H(f) for f in W.rglob('*') if f.is_file()}
    # Generate only a disposable iOS template, never overwrite verified app sources.
    if run('scaffold',['flutter','create','--no-pub','--platforms=ios','--project-name','o01_flutter_feasibility','--org','org.example.o01',str(W/'template')]): raise RuntimeError('Scaffold generation failed')
    shutil.copytree(W/'template'/'ios',W/'app'/'ios')
    run('pub-get',['flutter','pub','get','--enforce-lockfile'],W/'app')
    after={n:H(W/n) if (W/n).is_file() else None for n in before}; dump('workspace-integrity.json',{'before':before,'after':after,'changed':[n for n in before if before[n]!=after[n]]})
    if before!=after: errors.append('Disposable workspace original inputs changed; review required')
    ios=W/'app'/'ios'; shutil.copytree(ios,E/'ios-scaffold',ignore=shutil.ignore_patterns('Pods','build','.symlinks','xcuserdata'))
    for sdk in ['iphonesimulator','iphoneos']:
        for config in ['Debug','Release']:
            run(sdk+'-'+config,['xcodebuild','-project','Runner.xcodeproj','-scheme','Runner','-configuration',config,'-sdk',sdk,'-destination','generic/platform='+('iOS Simulator' if sdk=='iphonesimulator' else 'iOS'),'-showBuildSettings','CODE_SIGNING_ALLOWED=NO'],ios)
    # Collect resolved package metadata and relevant installed Flutter sources, without executing hooks.
    pc=W/'app'/'.dart_tool'/'package_config.json'
    if pc.exists(): shutil.copy2(pc,E/'package_config.json')
    flutter=pathlib.Path(shutil.which('flutter')).resolve().parent.parent
    for f in (flutter/'packages/flutter_tools/lib/src').rglob('*.dart'):
        if ('native_assets' in str(f) and ('ios' in str(f) or 'macos' in str(f))) or f.name in ['xcode.dart','xcodeproj.dart','cocoapods.dart']:
            dest=E/'flutter-source'/f.relative_to(flutter); dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(f,dest)
except Exception as ex: errors.append(str(ex))
finally:
    try: verify("after")
    except Exception as ex: errors.append(str(ex))
    dump('status.json',status); dump('errors.json',errors); dump('review.json',{**{f'IR41-{i:02}':'REVIEW REQUIRED' for i in range(1,13)},**{f'RI41-{i:02}':'REVIEW REQUIRED' for i in range(1,9)}})
    files={str(f.relative_to(E)):H(f) for f in E.rglob('*') if f.is_file()}; dump('archive-manifest.json',files)
    out=R/'o01-4B41-R1-evidence.zip'
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for f in E.rglob('*'):
            if f.is_file(): z.write(f,str(f.relative_to(E)))
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None and len({n.casefold() for n in z.namelist()})==len(z.namelist()) and set(z.namelist())==set(files)|{'archive-manifest.json'}
        assert all(hashlib.sha256(z.read(n)).hexdigest()==v for n,v in files.items())
    sys.exit(1 if errors or any(status.values()) else 0)
