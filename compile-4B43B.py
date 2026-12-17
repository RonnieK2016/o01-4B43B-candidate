"""R1 hosted compilation only. Local --integrity-only is non-compiling."""
import threading,time, argparse,hashlib,json,os,pathlib,plistlib,re,runpy,shutil,subprocess,sys,traceback,zipfile
import boundary_r3
import packaging_d43 as p
ROOT=pathlib.Path(__file__).resolve().parent
PRIOR=runpy.run_path(str(ROOT/'compile-4B42B.py'))
BUILD=['flutter','build','ios','--release','--no-codesign','--no-pub','--verbose']
def canon(x):return (json.dumps(x,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode()
def write(path,x):path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(canon(x))
def snapshot(root):
    return {f.relative_to(root).as_posix():p.digest(f) for f in sorted(root.rglob('*')) if f.is_file() and not f.is_symlink()}
def archive(e,out):
    files=snapshot(e)
    p.require('archive-manifest.json' not in files,'stale archive manifest')
    write(e/'archive-manifest.json',files)
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted(set(files)|{'archive-manifest.json'}):z.write(e/n,n)
    validate_archive(out)
def validate_archive(out):
    with zipfile.ZipFile(out) as z:
        files=json.loads(z.read('archive-manifest.json')); names=z.namelist()
        p.require(len(names)==len(set(n.casefold() for n in names)) and set(names)==set(files)|{'archive-manifest.json'} and z.testzip() is None,'archive membership/CRC')
        p.require(all(p.sha(z.read(n))==v for n,v in files.items()),'archive fingerprint mismatch')
def gitverify(root,manifest):
    def git(*a):return subprocess.run(['git',*a],cwd=root,check=True,capture_output=True).stdout
    tracked=set(git('ls-files','-z').decode().rstrip('\0').split('\0'))
    expected=set(manifest)|{'manifest-4B43B.json'}
    rows=[]
    for n,d in sorted(manifest.items()):
        row=dict(path=n,expected=d,errors=[])
        for kind in ('checkout','blob'):
            try:
                data=(root/n).read_bytes() if kind=='checkout' else git('cat-file','blob','HEAD:'+n)
                actual=dict(sha256=p.sha(data),size=len(data),crlf=data.count(b'\r\n'),lf=data.count(b'\n'),lf_sha256=p.sha(data.replace(b'\r\n',b'\n')))
                row[kind]=actual
                if actual!=d:row['errors'].append(kind+' fingerprint mismatch')
            except Exception:row['errors'].append(traceback.format_exc())
        try:
            a=git('check-attr','-z','text','filter','working-tree-encoding','ident','--',n).decode().split('\0')
            row['attributes']={a[i+1]:a[i+2] for i in range(0,len(a)-1,3)}
            if row['attributes']!={k:'unset' for k in ('text','filter','working-tree-encoding','ident')}:row['errors'].append('unsafe Git attributes')
        except Exception:row['errors'].append(traceback.format_exc())
        rows.append(row)
    m='manifest-4B43B.json'
    try: manifest_ok=git('cat-file','blob','HEAD:'+m)==(root/m).read_bytes()
    except Exception:manifest_ok=False
    return dict(rows=rows,missing_tracked=sorted(expected-tracked),extra_tracked=sorted(tracked-expected),manifest_blob_equal=manifest_ok,head=git('rev-parse','HEAD').decode().strip())
def gitpass(r):return not r['missing_tracked'] and not r['extra_tracked'] and r['manifest_blob_equal'] and all(not x['errors'] for x in r['rows'])
def copy_records(w,e,app=None):
    """Capture all recognized native products incl. extensionless files and object files.
    Capture failures are returned, never erase collected evidence."""
    entries={};errors=[]
    for base in (w/'app/.dart_tool',w/'app/build/ios',w/'app/build/native_assets'):
        if not base.exists():continue
        for f in sorted(base.rglob('*')):
            try:
                if f.is_symlink() or not f.is_file() or (app and f.is_relative_to(app)):continue
                rel=f.relative_to(w).as_posix()
                # All native_assets files, hook records, Mach-O magic, linker objects and build logs.
                if not ('native_assets' in f.parts or any(x.endswith('.dSYM') for x in f.parts) or 'hooks_runner' in f.parts or f.suffix in ('.json','.yaml','.dylib','.o','.a','.plist','.log','.txt','.xcactivitylog','.dill','.snapshot') or p.macho(f)):continue
                dest=e/'build-records'/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(f,dest);entries[rel]={'sha256':p.digest(dest),'size':dest.stat().st_size}
            except Exception:errors.append(dict(path=str(f),traceback=traceback.format_exc()))
    return dict(files=entries,errors=errors)
def bundle_inventory(app):
    files={};machs=[];problems=[]
    for f in sorted(app.rglob('*')):
        try:
            n=f.relative_to(app).as_posix()
            if f.is_symlink():
                files[n]={'symlink':os.readlink(f)}
                if not f.resolve().is_relative_to(app.resolve()):problems.append('escaping symlink '+n)
            elif f.is_file():
                files[n]={'sha256':p.digest(f),'size':f.stat().st_size}
                if p.macho(f):machs.append(n)
        except Exception:problems.append(traceback.format_exc())
    return files,machs,problems
def propagation(log):
    lines=log.splitlines();x=[l for l in lines if 'xcodebuild' in l and '-workspace Runner.xcworkspace' in l and '-resultBundlePath' in l]
    p.require(x and all('-configuration Release' in l and '-sdk iphoneos' in l and 'generic/platform=iOS' in l and 'generic/platform=iOS Simulator' not in l and 'CODE_SIGNING_REQUIRED=NO' in l and re.findall(r'(?<!\w)ARCHS=([^\s]+)',l)==['arm64'] and re.findall(r'(?<!\w)ONLY_ACTIVE_ARCH=([^\s]+)',l)==['NO'] and re.findall(r'(?<!\w)CODE_SIGNING_ALLOWED=([^\s]+)',l)==['NO'] for l in x),'actual Xcode command mismatch')
    a=[l for l in lines if 'flutter --verbose assemble' in l and '-dIosArchs=' in l]
    p.require(len(a)>=2 and all('-dIosArchs=arm64 ' in l and re.search(r'-dSdkRoot=\S*(?:iphoneos26\.5|iPhoneOS26\.5\.sdk)',l) for l in a),'actual assembly propagation mismatch')
    p.require('export ARCHS=arm64' in log and 'export ONLY_ACTIVE_ARCH=NO' in log and 'export CODE_SIGNING_ALLOWED=NO' in log and 'export CODE_SIGNING_REQUIRED=NO' in log and '** BUILD SUCCEEDED **' in log,'effective settings/build marker')
    return dict(xcode=x,assemble=a)
def package_graph(lock,config):
    # Locked YAML shape is preserved byte-for-byte; this extracts package names/source/version only.
    rows={};name=None
    for line in lock.splitlines():
        m=re.match(r'^  ([a-zA-Z0-9_]+):$',line)
        if m:name=m.group(1);rows[name]={}
        if name and line.startswith('    source: '):rows[name]['source']=line.split(': ',1)[1].strip('"')
        if name and line.startswith('    version: '):rows[name]['version']=line.split(': ',1)[1].strip('"')
        if line.startswith('sdks:'):break
    config_rows=config['packages'];names={x['name']:x for x in config_rows}
    p.require(len(rows)==58 and len(config_rows)==len(names)==59 and set(names)==set(rows)|{'o01_flutter_feasibility'},'locked package inventory mismatch')
    for n,d in rows.items():
        p.require('source' in d and 'version' in d,'lock parsing '+n)
        if d['source']=='hosted':p.require(names[n]['rootUri'].rstrip('/').endswith('/'+n+'-'+d['version']),'hosted version mismatch '+n)
    return dict(locked=rows,configuration=names)

def observe(w,e,stop):
    # Best-effort read-only sampling; never intercept or replace SDK tools.
    seen=set();events=[]
    while not stop.is_set():
        for base in (w/'app/build/native_assets',w/'app/build/ios/Release-iphoneos/native_assets'):
            for f in base.rglob('*'):
                try:
                    if f.is_symlink() or not f.is_file() or not p.macho(f):continue
                    b=f.read_bytes();h=p.sha(b);key=(str(f),h)
                    if key in seen:continue
                    dest=e/'transient-samples'/h;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b);seen.add(key);events.append(dict(path=str(f),sha256=h,size=len(b),monotonic_ns=time.monotonic_ns()))
                except OSError:continue
        stop.wait(.1)
    write(e/'transient-samples.json',events)

def aot(records,app,log,flutter,e):
    assets=app/'Frameworks/App.framework/flutter_assets'
    p.require(not any((assets/n).exists() for n in ('kernel_blob.bin','vm_snapshot_data','isolate_snapshot_data')),'Debug assets in Release')
    # Flutter can use app-aot-elf or assembly; require actual command, not a mention.
    lines=[l for l in log.splitlines() if 'executing:' in l and 'gen_snapshot' in l and '--snapshot_kind=app-aot-' in l]
    p.require(len(lines)==1,'missing/ambiguous AOT command')
    import shlex
    args=shlex.split(lines[0].split('executing:',1)[1].strip());tool=pathlib.Path(args[0]);p.require(tool.is_file() and tool.resolve().is_relative_to(flutter.resolve()) and 'ios-release' in str(tool),'AOT tool identity')
    kernels=list(records.rglob('app.dill'));p.require(len(kernels)==1 and str(kernels[0].relative_to(records)).removeprefix('app/') in lines[0],'kernel input correlation')
    final=app/'Frameworks/App.framework/App';row=p.parse(final.read_bytes());p.require(any(k.startswith('__TEXT/') for k in row['sections']),'AOT executable sections missing')
    candidates=[f for f in records.rglob('App') if f.is_file() and p.macho(f)]
    matches=[str(f.relative_to(records)) for f in candidates if p.digest(f)==p.digest(final)]
    p.require(matches,'AOT intermediate/final byte correlation missing')
    nm=subprocess.run(['xcrun','nm','-g',str(final)],capture_output=True,timeout=60);(e/'aot-nm.stdout').write_bytes(nm.stdout);(e/'aot-nm.stderr').write_bytes(nm.stderr)
    p.require(nm.returncode==0 and b'DartIsolateSnapshotInstructions' in nm.stdout and b'DartVmSnapshotInstructions' in nm.stdout,'AOT snapshot symbols missing')
    engine=app/'Frameworks/Flutter.framework/Flutter';engine_candidates=list((flutter/'bin/cache/artifacts/engine/ios-release').rglob('Flutter'));engine_rows=[dict(path=str(f),sha256=p.digest(f)) for f in engine_candidates if f.is_file()]
    p.require(engine_rows,'Release engine cache artifact missing')
    return dict(engine_candidates=engine_rows,embedded_engine_sha256=p.digest(engine),command=args,tool_sha256=p.digest(tool),kernel_sha256=p.digest(kernels[0]),matching_intermediates=matches,final_sha256=p.digest(final),review='REVIEW REQUIRED: AOT symbols and engine provenance; tool fingerprint post-build only')

class Runner:
    def __init__(self,root,e,w):
        self.root=root;self.e=e;self.w=w;self.commands={};self.errors=[];self.checks={};self.review=[];self.tools={};self.rows={};self.sign={}
    def dump(self,n,x):write(self.e/n,x)
    def error(self,name):self.errors.append(dict(stage=name,traceback=traceback.format_exc()))
    def command(self,n,args,cwd=None,env=None,merge=False):
        r=dict(argv=list(map(str,args)),cwd=str(cwd or self.root),returncode=-1,stdout='',stderr='')
        try:
            c=subprocess.run(args,cwd=cwd or self.root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT if merge else subprocess.PIPE,timeout=1800)
            r.update(returncode=c.returncode,stdout=c.stdout.decode('utf-8',errors='replace'),stderr=(c.stderr or b'').decode('utf-8',errors='replace'))
            # Preserve exact command stream bytes as well as decoded JSON/inspection view.
            (self.e/(n+'.stdout')).write_bytes(c.stdout);(self.e/(n+'.stderr')).write_bytes(c.stderr or b'')
        except Exception:
            r['traceback']=traceback.format_exc();self.errors.append(dict(stage=n,traceback=r['traceback']))
            ex=sys.exc_info()[1]
            if isinstance(ex,subprocess.TimeoutExpired):
                (self.e/(n+'.stdout')).write_bytes(ex.stdout or b'');(self.e/(n+'.stderr')).write_bytes(ex.stderr or b'')
        self.commands[n]={k:v for k,v in r.items() if k not in ('stdout','stderr')};return r
    def must(self,*a,**kw):
        r=self.command(*a,**kw);p.require(r['returncode']==0,'command failed '+a[0]);return r['stdout']
    def check(self,n,fn):
        try:
            v=fn();self.checks[n]={'status':'PASS','result':v}
        except Exception:self.checks[n]={'status':'FAIL','traceback':traceback.format_exc()}
    def fingerprint_tools(self,phase):
        for name in ('clang','ld','ar','lipo','install_name_tool','otool','vtool','codesign','file','ditto','dsymutil','strip'):
            try:
                selected=(self.must('tool-'+phase+'-'+name,['xcrun','--find',name]).strip() if name not in ('codesign','file','ditto') else '/usr/bin/'+name)
                path=pathlib.Path(selected); resolved=path.resolve(); identity=dict(resolved=str(resolved),sha256=p.digest(resolved),size=resolved.stat().st_size)
                row=self.tools.setdefault(name,{'selected':selected});p.require(row['selected']==selected,'tool path changed')
                row[phase]=identity
            except Exception:self.error('tool-'+phase+'-'+name)
        self.dump('native-tool-identities.json',self.tools)
    def inspect(self,app):
        # First archive available bytes and copy all relevant intermediates. Do not run acceptance until collection finishes.
        files,natives,problems=bundle_inventory(app);self.dump('bundle-inventory.json',files);self.dump('inventory-problems.json',problems)
        self.command('bundle-archive',['/usr/bin/ditto','-c','-k','--keepParent',str(app),str(self.e/'device-app.zip')])
        for i,n in enumerate(natives):
            f=app/n;key=f'binary-{i}';row={'path':n,'inspection':{}}
            for field,cmd in [('arch',['xcrun','lipo','-archs']),('build',['xcrun','vtool','-show-build']),('loads',['xcrun','otool','-l']),('dependencies',['xcrun','otool','-L']),('file',['/usr/bin/file'])]:
                row['inspection'][field]=self.command(key+'-'+field,cmd+[str(f)])
            try:row['parsed']=p.parse(f.read_bytes())
            except Exception:row['parse_error']=traceback.format_exc()
            self.rows[n]=row
        scopes=['.']+natives+sorted({str(pathlib.PurePosixPath(n).parent) for n in natives if '.framework/' in n})
        for i,n in enumerate(scopes):
            f=app if n=='.' else app/n
            self.sign[n]={'display':self.command(f'sign-{i}-display',['/usr/bin/codesign','-dv','--verbose=4',str(f)]),'verify':self.command(f'sign-{i}-verify',['/usr/bin/codesign','--verify','--strict','--verbose=4',str(f)])}
        self.dump('macho.json',self.rows);self.dump('signatures.json',self.sign)
        return files,natives,problems
    def execute(self,integrity_only,regression_log):
        manifest=p.readj(self.root/'manifest-4B43B.json')
        self.dump('scope.json',dict(configuration_only_experiment='WITHDRAWN; execution prohibited',device_release_build_authorized=not integrity_only,installation=False,runtime=False,scaffold_amendment=False))
        if regression_log:shutil.copy2(regression_log,self.e/'runner-regression.txt')
        before=None
        try:
            report=gitverify(self.root,manifest);self.dump('integrity-before.json',report);p.require(gitpass(report),'Git/input verification failed')
            if integrity_only:return
            p.require(not self.w.exists(),'fresh disposable workspace required')
            p.require(regression_log is not None and (self.e/'runner-regression.txt').is_file(),'hosted regression transcript required')
            p.require(not os.environ.get('REVIEWED_SOURCE_SHA256'),'withdrawn experiment approval prohibited')
            env=p.environment(os.environ)
            for n,args in [('host',['uname','-a']),('os',['sw_vers']),('xcode',['xcodebuild','-version']),('developer',['xcode-select','-p']),('sdks',['xcodebuild','-showsdks']),('device-sdk',['xcrun','--sdk','iphoneos','--show-sdk-version']),('sim-sdk',['xcrun','--sdk','iphonesimulator','--show-sdk-version']),('simulators',['xcrun','simctl','list','-j']),('pods',['pod','--version']),('flutter',['flutter','--version','--machine']),('doctor',['flutter','doctor','-v'])]:self.must(n,args)
            get=lambda n:(self.e/(n+'.stdout')).read_text()
            expected=p.readj(self.root/'baseline.json')['sdk'];actual=json.loads(get('flutter'))
            p.require(all(actual.get(k)==v for k,v in expected.items()) and get('xcode').splitlines()[:2]==['Xcode 26.5','Build version 17F42'] and os.uname().machine=='arm64' and all(get(n).strip()=='26.5' for n in ('device-sdk','sim-sdk')),'toolchain identity')
            flutter=pathlib.Path(shutil.which('flutter')).resolve().parent.parent
            source,diagnostics=PRIOR['collect'](flutter,self.e/'flutter-source',p.readj(self.root/'references/4B42A-source-sha256.json'))
            self.dump('source-manifest.json',source);self.dump('source-diagnostics.json',diagnostics)
            p.require(source==p.readj(self.root/'references/4B42A-R3-reviewed-source.json') and not any(diagnostics.values()),'source mismatch')
            self.w.mkdir();shutil.copytree(self.root/'app',self.w/'app');shutil.copytree(self.root/'core',self.w/'core')
            before=snapshot(self.w);self.dump('boundary-preconditions.json',boundary_r3.preconditions(self.w))
            self.must('pub-get',['flutter','pub','get','--enforce-lockfile'],cwd=self.w/'app',merge=True)
            self.dump('boundary-post-pub.json',boundary_r3.preconditions(self.w));self.dump('boundary-controls.json',boundary_r3.controls())
            self.fingerprint_tools('before')
            p.require(len(self.tools)==12 and all('before' in x for x in self.tools.values()),'native executable discovery failed')
            self.command('clang-version',[self.tools['clang']['selected'],'--version']);self.command('ld-version',[self.tools['ld']['selected'],'-v'])
            self.dump('build-contract.json',dict(argv=BUILD,overrides=p.OVERRIDES))
            stop=threading.Event();observer=threading.Thread(target=observe,args=(self.w,self.e,stop),daemon=True);observer.start()
            try:build=self.command('device-build',BUILD,cwd=self.w/'app',env=env,merge=True)
            finally:stop.set();observer.join()
            # Failure still collects available records and inspects existing app(s).
            self.fingerprint_tools('after')
            apps=sorted((self.w/'app/build/ios/iphoneos').glob('*.app'))
            app=apps[0] if len(apps)==1 else None
            self.dump('discovered-apps.json',[str(a) for a in apps])
            records=copy_records(self.w,self.e,app);self.dump('build-record-inventory.json',records)
            # Read-only source capture of the active Objective-C hook's reported dependency files.
            source_rows={};source_errors=[];source_expected=[]
            for f in sorted((self.e/'build-records/app/.dart_tool/hooks_runner/objective_c').glob('*/output.json')):
                try:
                    inp=p.readj(f.with_name('input.json'));root=pathlib.Path(inp['package_root']).resolve()
                    out=p.readj(f);reported=p.objective_dependency_inventory(out,p.readj(f.with_name('dependencies.dependencies_hash_file.json')));deps=list(reported);source_expected.extend(deps)
                    for path in deps:
                        src=pathlib.Path(path).resolve();rel=src.relative_to(root);dst=self.e/'objective-c-source'/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(src,dst);p.require(dst.stat().st_size==reported[path],'hook dependency size mismatch');source_rows[str(src)]=p.digest(dst)
                except Exception:source_errors.append(traceback.format_exc())
            self.dump('objective-c-source-capture.json',dict(files=source_rows,errors=source_errors))
            try:shutil.copytree(self.w/'app/ios',self.e/'ios-scaffold',ignore=shutil.ignore_patterns('Pods','build','.symlinks','xcuserdata'))
            except Exception:self.error('iOS-scaffold')
            try:shutil.copy2(self.w/'app/.dart_tool/package_config.json',self.e/'package_config.json')
            except Exception:self.error('package-config')
            if app:files,natives,problems=self.inspect(app)
            else:files,natives,problems={},[],['expected exactly one app']
            # Collection complete. Acceptance checks are independent; one failure never skips another.
            rows={n:r['parsed'] for n,r in self.rows.items() if 'parsed' in r}
            self.check('compilation',lambda:p.require(build['returncode']==0 and app is not None,'compilation failed or missing app'))
            self.check('architecture-propagation',lambda:propagation(build['stdout']))
            self.check('locked-package-graph',lambda:package_graph((self.root/'app/pubspec.lock').read_text(),p.readj(self.e/'package_config.json')))
            self.check('record-collection',lambda:p.require(not records['errors'] and not source_errors and bool(source_rows) and set(source_rows)==set(source_expected),'record/source collection failures'))
            self.check('native-tools',lambda:p.require(len(self.tools)==12 and all(t.get('before')==t.get('after') for t in self.tools.values()),'tool fingerprint changed'))
            self.check('bundle-inventory',lambda:p.require(not problems and set(rows)==set(natives) and all(v['returncode']==0 for r in self.rows.values() for v in r['inspection'].values()) and all(r['inspection']['arch']['stdout'].strip()=='arm64' and re.search(r'(?m)^\s*platform\s+(?:IOS|2)\s*$',r['inspection']['build']['stdout']) for r in self.rows.values()),'bundle inspection incomplete'))
            self.check('bundle-archive',lambda:p.bundle_zip(self.e/'device-app.zip',app.name,files))
            self.check('mach-o-inventory',lambda:p.inventory(rows))
            self.check('native-dependencies',lambda:p.resolve_loads(rows))
            self.check('aot-provenance',lambda:aot(self.e/'build-records',app,build['stdout'],flutter,self.e))
            def manifests():
                final=p.readj(app/'Frameworks/App.framework/flutter_assets/NativeAssetsManifest.json');p.asset_manifest(final)
                candidates=list((self.e/'build-records/app/.dart_tool/flutter_build').glob('*/native_assets.json'));p.require(len(candidates)==1,'missing/ambiguous native manifest')
                p.require(p.readj(candidates[0])==final,'manifest continuity');return final
            self.check('native-asset-manifest',manifests)
            def plists():
                vals={}
                for n in ['Info.plist']+[str(pathlib.PurePosixPath(v).parent/'Info.plist') for v in p.FRAMEWORKS.values()]:
                    val=plistlib.loads((app/n).read_bytes());expected='Runner' if n=='Info.plist' else pathlib.PurePosixPath(n).parent.name.removesuffix('.framework')
                    p.require(val['CFBundleExecutable']==expected and tuple(map(int,val['MinimumOSVersion'].split('.'))) <=(15,0,0),'plist executable/minimum '+n);vals[n]=val
                p.require(vals['Info.plist']['CFBundleSupportedPlatforms']==['iPhoneOS'] and vals['Info.plist']['DTPlatformName']=='iphoneos','bundle simulator identity')
                p.require(not (app/'embedded.mobileprovision').exists(),'unexpected embedded provisioning profile')
                return {n:{k:v for k,v in val.items() if k in ('CFBundleExecutable','CFBundleIdentifier','CFBundleVersion','CFBundleShortVersionString','MinimumOSVersion','CFBundleSupportedPlatforms','DTPlatformName','DTSDKName','CFBundlePackageType')} for n,val in vals.items()}
            self.check('bundle-plists',plists)
            def spm():
                ios=self.e/'ios-scaffold';sp=(ios/'Flutter/ephemeral/Packages/FlutterGeneratedPluginSwiftPackage/Package.swift').read_text();p.require('type: .static' in sp and 'FlutterFramework' in sp and 'Resolved source packages:' in build['stdout'] and 'FlutterGeneratedPluginSwiftPackage:' in build['stdout'] and not any(x.name=='Podfile' for x in ios.rglob('*')),'SPM integration mismatch');return 'static SPM product and no Podfile'
            self.check('spm-integration',spm)
            for pkg in p.ASSETS:self.check('provenance-'+pkg,lambda pkg=pkg:p.provenance(self.e/'build-records',str(self.w),rows,build['stdout'],pkg,self.tools))
            for n,s in self.sign.items():
                self.check('signing:'+n,lambda n=n,s=s:p.signature_result(n,s['display'],s['verify'],rows,(app/'_CodeSignature/CodeResources').is_file()))
            self.review=[k for k,v in self.checks.items() if isinstance(v.get('result'),str) and v['result'].startswith('REVIEW_REQUIRED')] + ['D43-07 AOT symbols/engine provenance','D43-05/06 transient transformation coverage']
        except Exception:self.error('execution')
        finally:
            if before is not None:
                try:
                    after={n:p.digest(self.w/n) if (self.w/n).is_file() else None for n in before};generated=sorted(set(snapshot(self.w))-set(before))
                    classes={'app/build/':'build output','app/.dart_tool/':'Dart generated records','app/ios/Flutter/ephemeral/':'SPM/Flutter ephemeral','app/ios/Flutter/Generated.xcconfig':'generated xcconfig','app/ios/Flutter/flutter_export_environment.sh':'generated environment','app/ios/Runner/GeneratedPluginRegistrant':'generated registrant','app/.flutter-plugins-dependencies':'generated plugin metadata','app/android/local.properties':'local environment'};classified={n:next((v for k,v in classes.items() if n.startswith(k)),'UNCLASSIFIED') for n in generated}
                    self.dump('workspace-integrity.json',dict(before=before,after=after,changed=[n for n in before if before[n]!=after[n]],generated=classified));self.check('generated-path-classification',lambda:p.require('UNCLASSIFIED' not in classified.values(),'unclassified generated paths'));self.check('protected-workspace',lambda:p.require(before==after,'protected workspace changed'))
                except Exception:self.error('protected-workspace')
                # Also collect partial results when preparation/build unexpectedly raises.
                if not (self.e/'build-record-inventory.json').exists():self.dump('build-record-inventory.json',copy_records(self.w,self.e))
            try:
                report=gitverify(self.root,manifest);self.dump('integrity-after.json',report);p.require(gitpass(report),'post Git integrity')
            except Exception:self.error('post-integrity')
            self.dump('commands.json',self.commands);self.dump('errors.json',self.errors);self.dump('acceptance-checks.json',self.checks)
            self.dump('review.json',dict(machine_review_required=self.review,manual_acceptance={f'D43-{i:02}':'REVIEW REQUIRED' for i in range(1,11)},closure=False))
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--integrity-only',action='store_true');ap.add_argument('--regression-log',type=pathlib.Path);args=ap.parse_args()
    label='preflight' if args.integrity_only else 'evidence'
    e=ROOT/('evidence-4B43B-'+label);out=ROOT/('o01-4B43B-'+label+'.zip')
    p.require(not e.exists() and not out.exists(),'fresh evidence paths required')
    e.mkdir();r=Runner(ROOT,e,ROOT/'workspace-4B43B')
    try:r.execute(args.integrity_only,args.regression_log)
    except Exception:
        r.error('top-level-runner');r.dump('errors.json',r.errors);r.dump('commands.json',r.commands);r.dump('acceptance-checks.json',r.checks)
    archive(e,out)
    # Nonzero review exit intentionally retained for known unresolved Runner signature.
    failed=bool(r.errors or any(v['status']=='FAIL' for v in r.checks.values()))
    print('Validated',out.name,'failed=',failed,'review=',r.review)
    return 1 if failed else 2 if r.review else 0
if __name__=='__main__':sys.exit(main())
