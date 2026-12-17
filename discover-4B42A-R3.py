import boundary_r3
import traceback,hashlib,json,os,pathlib,shutil,subprocess,sys,zipfile
R=pathlib.Path(__file__).resolve().parent; E=R/'evidence-4B42A-R3'; W=R/'workspace-4B42A-R3'
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())
H=sha256_file

def canonical(data):
    return (json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode('utf-8')

def collect(flutter, destination, previous):
    paths={f.relative_to(flutter).as_posix() for f in (flutter/'packages/flutter_tools').rglob('*.dart') if not any(x in f.relative_to(flutter).as_posix() for x in ('/test/','/test_data/','/.dart_tool/'))} | set(previous)
    source={}; failures={}
    for rel in sorted(paths):
        try:
            f=flutter/rel; data=f.read_bytes(); dest=destination/rel; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(data); source[rel]=sha256_bytes(data)
        except Exception:
            failures[rel]=traceback.format_exc()
    missing=sorted(set(previous)-set(source))
    mismatch={n:{'expected':v,'actual':source[n]} for n,v in previous.items() if n in source and source[n]!=v}
    return source,{'missing':missing,'mismatched':mismatch,'collection_failures':failures}

def gate(snapshot, approval, valid):
    return {'snapshot_sha256':snapshot,'provided_approval':approval,'identity_match':bool(valid and approval and approval==snapshot),'authorized':False,'scope':'R3 discovery only; independent review and subsequent explicit authorization required'}

status={}; errors=[]; stage='initialization'
def dump(n,v): (E/n).write_bytes(canonical(v))
def run(n,args,cwd=R):
    try:
        r=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=900); (E/(n+'.txt')).write_bytes(r.stdout); status[n]=r.returncode; return r.returncode
    except Exception as ex: errors.append({'stage':n,'traceback':traceback.format_exc()}); status[n]=-1; return -1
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
if __name__ == '__main__':
    manifest=json.loads((R/'manifest-4B42A-R3.json').read_text())
    E.mkdir(exist_ok=False)
    dump('configuration-gate.json',gate(None,os.environ.get('REVIEWED_SOURCE_SHA256',''),False))
    try:
        verify("before")
        if '--integrity-only' in sys.argv: raise SystemExit(0)
        for n,args in [('host',['uname','-a']),('os',['sw_vers']),('xcode',['xcodebuild','-version']),('developer',['xcode-select','-p']),('sdks',['xcodebuild','-showsdks']),('device-sdk',['xcrun','--sdk','iphoneos','--show-sdk-version']),('sim-sdk',['xcrun','--sdk','iphonesimulator','--show-sdk-version']),('simulators',['xcrun','simctl','list','-j']),('pods',['pod','--version']),('flutter',['flutter','--version','--machine']),('doctor',['flutter','doctor','-v'])]: run(n,args)
        b=json.loads((R/'baseline.json').read_text())['sdk']; actual=json.loads((E/'flutter.txt').read_text()); assert all(actual.get(k)==v for k,v in b.items()), 'Flutter identity mismatch'
        assert (E/'xcode.txt').read_text().splitlines()[:2]==['Xcode 26.5','Build version 17F42'], 'Xcode mismatch'
        assert os.uname().machine=='arm64' and all((E/(n+'.txt')).read_text().strip()=='26.5' for n in ['device-sdk','sim-sdk']), 'Host/SDK mismatch'
        flutter=pathlib.Path(shutil.which('flutter')).resolve().parent.parent
        stage='source collection'
        previous=json.loads((R/'references/4B42A-source-sha256.json').read_text())
        source,diagnostics=collect(flutter,E/'flutter-source',previous)
        if source != json.loads((R/'references/4B42A-R3-reviewed-source.json').read_text()): raise RuntimeError('R2 source snapshot mismatch')
        dump('source-manifest.json',source)
        snapshot=sha256_file(E/'source-manifest.json')
        dump('source-diagnostics.json',diagnostics)
        approval=os.environ.get('REVIEWED_SOURCE_SHA256','').strip()
        valid=not any(diagnostics.values())
        dump('configuration-gate.json',gate(snapshot,approval,valid))
        if not valid: raise RuntimeError('Required source collection failed')
        if approval: raise RuntimeError('R3 discovery only: approval input prohibited')
        stage='workspace preparation'
        W.mkdir(exist_ok=False); shutil.copytree(R/'app',W/'app'); shutil.copytree(R/'core',W/'core')
        dump('boundary-preconditions.json',boundary_r3.preconditions(W))
        before={f.relative_to(W).as_posix():H(f) for f in W.rglob('*') if f.is_file()}
        try:
            if run('pub-get',['flutter','pub','get','--enforce-lockfile'],W/'app'): raise RuntimeError('Locked resolution failed')
            ios=W/'app'/'ios'
            dump('boundary-post-pub.json',boundary_r3.preconditions(W))
            dump('boundary-controls.json',boundary_r3.controls())
            run('ios-build-help',['flutter','build','ios','--help','--verbose'])
            boundary_r3.require_settings(boundary_r3.SETTINGS)
            run('workspace-arm64-settings',['xcodebuild','-workspace','Runner.xcworkspace','-scheme','Runner','-configuration','Debug','-sdk','iphonesimulator','-destination','generic/platform=iOS Simulator','-showBuildSettings','ARCHS=arm64','ONLY_ACTIVE_ARCH=NO','CODE_SIGNING_ALLOWED=NO'],ios)
            for tool in ['lipo','otool','vtool','codesign','plutil','clang','file']:
                run('tool-'+tool,['xcrun','--find',tool])
            shutil.copytree(ios,E/'ios-scaffold',ignore=shutil.ignore_patterns('Pods','build','.symlinks','xcuserdata'))
            shutil.copy2(W/'app'/'.dart_tool'/'package_config.json',E/'package_config.json')
        finally:
            after={n:H(W/n) if (W/n).is_file() else None for n in before}; dump('workspace-integrity.json',{'before':before,'after':after,'changed':[n for n in before if before[n]!=after[n]]})
            if before!=after: errors.append('Protected workspace inputs changed')
            products=[f.relative_to(W).as_posix() for f in W.rglob('*') if f.suffix in ('.app','.o','.dylib','.a') and f.relative_to(W).as_posix() not in before]
            dump('unexpected-products.json',products)
            if products: errors.append('Unexpected potential compilation products')
    except Exception as ex: errors.append({'stage':stage,'traceback':traceback.format_exc()})
    finally:
        try: verify("after")
        except Exception as ex: errors.append({'stage':stage,'traceback':traceback.format_exc()})
        dump('status.json',status); dump('errors.json',errors); dump('review.json',{f'RA42-{i:02}':'REVIEW REQUIRED' for i in range(1,11)})
        files={f.relative_to(E).as_posix():H(f) for f in E.rglob('*') if f.is_file()}; dump('archive-manifest.json',files)
        out=R/'o01-4B42A-R3-evidence.zip'
        with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
            for f in E.rglob('*'):
                if f.is_file(): z.write(f,f.relative_to(E).as_posix())
        with zipfile.ZipFile(out) as z:
            assert z.testzip() is None and len({n.casefold() for n in z.namelist()})==len(z.namelist()) and set(z.namelist())==set(files)|{'archive-manifest.json'}
            assert all(hashlib.sha256(z.read(n)).hexdigest()==v for n,v in files.items())
        sys.exit(1 if errors or any(status.values()) else 0)
