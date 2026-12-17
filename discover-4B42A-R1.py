import hashlib,json,os,pathlib,shutil,subprocess,sys,zipfile
R=pathlib.Path(__file__).resolve().parent; E=R/'evidence-4B42A-R1'; W=R/'workspace-4B42A-R1'; E.mkdir(exist_ok=False)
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
            if row['attributes'].get('text')!='unset' or any(row['attributes'].get(k) != 'unset' for k in ('filter','working-tree-encoding','ident')): row['errors'].append('unsafe attributes')
        except Exception as ex: row['errors'].append(str(ex))
        rows.append(row)
    dump('integrity-'+phase+'.json',rows)
    if any(r['errors'] for r in rows): raise RuntimeError('Git/input integrity failure: '+phase)
manifest=json.loads((R/'manifest-4B42A-R1.json').read_text())
try:
    verify("before")
    if '--integrity-only' in sys.argv: raise SystemExit(0)
    for n,args in [('host',['uname','-a']),('os',['sw_vers']),('xcode',['xcodebuild','-version']),('developer',['xcode-select','-p']),('sdks',['xcodebuild','-showsdks']),('device-sdk',['xcrun','--sdk','iphoneos','--show-sdk-version']),('sim-sdk',['xcrun','--sdk','iphonesimulator','--show-sdk-version']),('simulators',['xcrun','simctl','list','-j']),('pods',['pod','--version']),('flutter',['flutter','--version','--machine']),('doctor',['flutter','doctor','-v'])]: run(n,args)
    b=json.loads((R/'baseline.json').read_text())['sdk']; actual=json.loads((E/'flutter.txt').read_text()); assert all(actual.get(k)==v for k,v in b.items()), 'Flutter identity mismatch'
    assert (E/'xcode.txt').read_text().splitlines()[:2]==['Xcode 26.5','Build version 17F42'], 'Xcode mismatch'
    assert os.uname().machine=='arm64' and all((E/(n+'.txt')).read_text().strip()=='26.5' for n in ['device-sdk','sim-sdk']), 'Host/SDK mismatch'
    flutter=pathlib.Path(shutil.which('flutter')).resolve().parent.parent
    # Capture all tool Dart sources, including transitive configuration helpers.
    source={}
    for f in sorted((flutter/'packages/flutter_tools').rglob('*.dart')):
        rel=f.relative_to(flutter).as_posix()
        if '/test/' in rel or '/test_data/' in rel or '/.dart_tool/' in rel: continue
        dest=E/'flutter-source'/rel; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(f,dest); source[rel]=H(f)
    dump('source-manifest.json',source)
    snapshot=H((E/'source-manifest.json').read_bytes())
    previous=json.loads((R/'references/4B42A-source-sha256.json').read_text())
    assert all(source.get(n)==v for n,v in previous.items()), 'Previously collected SDK source mismatch'
    approval=os.environ.get('REVIEWED_SOURCE_SHA256','').strip()
    dump('configuration-gate.json',{'snapshot_sha256':snapshot,'provided_approval':approval,'authorized':bool(approval and approval==snapshot),'scope':'manual independent non-compilation source review required; hash is identity only'})
    if approval and approval!=snapshot: raise RuntimeError('Reviewed source snapshot mismatch')
    W.mkdir(exist_ok=False); shutil.copytree(R/'app',W/'app'); shutil.copytree(R/'core',W/'core')
    before={str(f.relative_to(W)):H(f) for f in W.rglob('*') if f.is_file()}
    try:
        if run('pub-get',['flutter','pub','get','--enforce-lockfile'],W/'app'): raise RuntimeError('Locked resolution failed')
        ios=W/'app'/'ios'
        run('ios-build-help',['flutter','build','ios','--help','--verbose'])
        if approval:
            if run('config-only',['flutter','build','ios','--simulator','--debug','--config-only','--no-pub','--verbose'],W/'app'): raise RuntimeError('Configuration-only operation failed')
        run('workspace-arm64-settings',['xcodebuild','-workspace','Runner.xcworkspace','-scheme','Runner','-configuration','Debug','-sdk','iphonesimulator','-destination','generic/platform=iOS Simulator','-showBuildSettings','ARCHS=arm64','ONLY_ACTIVE_ARCH=NO','CODE_SIGNING_ALLOWED=NO'],ios)
        for tool in ['lipo','otool','vtool','codesign','plutil','clang','file']:
            run('tool-'+tool,['xcrun','--find',tool])
        shutil.copytree(ios,E/'ios-scaffold',ignore=shutil.ignore_patterns('Pods','build','.symlinks','xcuserdata'))
        shutil.copy2(W/'app'/'.dart_tool'/'package_config.json',E/'package_config.json')
    finally:
        after={n:H(W/n) if (W/n).is_file() else None for n in before}; dump('workspace-integrity.json',{'before':before,'after':after,'changed':[n for n in before if before[n]!=after[n]]})
        if before!=after: errors.append('Protected workspace inputs changed')
        products=[str(f.relative_to(W)) for f in W.rglob('*') if f.suffix in ('.app','.o','.dylib','.a') and str(f.relative_to(W)) not in before]
        dump('unexpected-products.json',products)
        if products: errors.append('Unexpected potential compilation products')
except Exception as ex: errors.append(str(ex))
finally:
    try: verify("after")
    except Exception as ex: errors.append(str(ex))
    dump('status.json',status); dump('errors.json',errors); dump('review.json',{f'RA42-{i:02}':'REVIEW REQUIRED' for i in range(1,11)})
    files={str(f.relative_to(E)):H(f) for f in E.rglob('*') if f.is_file()}; dump('archive-manifest.json',files)
    out=R/'o01-4B42A-R1-evidence.zip'
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for f in E.rglob('*'):
            if f.is_file(): z.write(f,str(f.relative_to(E)))
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None and len({n.casefold() for n in z.namelist()})==len(z.namelist()) and set(z.namelist())==set(files)|{'archive-manifest.json'}
        assert all(hashlib.sha256(z.read(n)).hexdigest()==v for n,v in files.items())
    sys.exit(1 if errors or any(status.values()) else 0)
