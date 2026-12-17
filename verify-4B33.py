import pathlib as P, subprocess as S, json, hashlib, os, re, shutil, traceback, urllib.parse, sys, zipfile
R=P.Path(__file__).resolve().parent; A=R/'app'; G=A/'android'; O=R/'evidence-4B33'; O.mkdir(); B=json.loads((R/'baseline.json').read_text()); M=json.loads((R/'manifest-4B33.json').read_text()); status={}
def write(n,x): (O/n).write_text(json.dumps(x,indent=2),encoding='utf-8')
def require(x,m):
 if not x: raise RuntimeError(m)
def integrity():
 for n,h in M.items(): require(hashlib.sha256((R/n).read_bytes()).hexdigest()==h,'Changed '+n)
def run(n,args,cwd=R,env=None,strict=True):
 status[n]='RUNNING';write('status.json',status)
 with (O/(n+'.txt')).open('wb') as f:
  p=S.Popen(args,cwd=cwd,env=env,stdout=f,stderr=S.STDOUT)
  try: code=p.wait(timeout=1800)
  except S.TimeoutExpired:
   status[n]='UNRESOLVED_EXTERNAL_DEADLINE';write('status.json',status);S.run(['taskkill','/PID',str(p.pid),'/T','/F'],timeout=30);raise
 status[n]=code;write('status.json',status)
 if strict: require(code==0,n+' failed')
 return (O/(n+'.txt')).read_text(encoding='utf-8-sig',errors='replace')
ctx={}
def main():
 require(os.name=='nt','Windows only');integrity();ctx['preflight']=False
 require(not (A/'build').exists() and not (G/'app/.cxx').exists(),'Use fresh extraction')
 def flutter(n,*a): return run(n,['cmd.exe','/d','/c','flutter',*a],A,ctx.get('env'))
 i=json.loads(flutter('flutter','--version','--machine'));require(all(i.get(k)==v for k,v in B['sdk'].items()),'SDK mismatch')
 doctor=flutter('doctor','doctor','-v');sdk=P.Path(re.search(r'Android SDK at\s+(.+)',doctor)[1].strip());java=P.Path(re.search(r'Java binary at:\s*(.+)',doctor)[1].strip());java=java if java.exists() else java.with_suffix('.exe');env=os.environ.copy();env.update(JAVA_HOME=str(java.parent.parent),ANDROID_HOME=str(sdk),ANDROID_SDK_ROOT=str(sdk));env['PATH']=str(java.parent)+os.pathsep+env['PATH'];require('21.0.10' in run('java',[str(java),'-version']),'Java mismatch')
 ctx.update(sdk=sdk,env=env)
 ndk=sdk/'ndk/28.2.13676358'
 config=flutter('flutter-config','config','--list')
 matches=re.findall(r'^\s*android-ndk\s*:\s*(.*)$',config,re.M)
 require(len(matches)<=1,'Ambiguous android-ndk configuration')
 for value in matches:
  if value.strip() not in ('','(Not set)','Not set','null'):
   require(P.Path(value.strip()).resolve()==ndk.resolve(),'Conflicting Flutter android-ndk')
 write('ndk-environment.json',{k:os.environ.get(k) for k in ('ANDROID_NDK_HOME','ANDROID_NDK_PATH','ANDROID_NDK_ROOT','NDK_HOME')})
 env['ANDROID_NDK_HOME']=str(ndk)
 for k in ('ANDROID_NDK_PATH','ANDROID_NDK_ROOT','NDK_HOME'):env.pop(k,None)
 approved=json.loads((R/'R2A-ndk-inventory.json').read_text())[0]
 actual={}
 for t in approved['tools']:
  name=P.PureWindowsPath(t['path']).name; f=ndk/'toolchains/llvm/prebuilt/windows-x86_64/bin'/name
  actual[name]={'path':str(f),'sha256':hashlib.sha256(f.read_bytes()).hexdigest()}
  require(actual[name]['sha256']==t['sha256'],'NDK fingerprint drift '+name)
 write('ndk-tools.json',actual)
 # Local machine metadata only; never edit Gradle configuration.
 (G/'local.properties').write_text('flutter.sdk='+str(i['flutterRoot']).replace('\\','/')+'\nsdk.dir='+str(sdk).replace('\\','/')+'\n')
 flutter('resolve','pub','get','--enforce-lockfile');integrity()
 pc=json.loads((A/'.dart_tool/package_config.json').read_text()); roots={}
 for p in pc['packages']:
  if p['name'] in ('jni','jni_flutter','jni_util','sqlite3'):
   u=urllib.parse.urlparse(p['rootUri']); roots[p['name']]=P.Path(urllib.parse.unquote(u.path).lstrip('/') if u.scheme=='file' else A/'.dart_tool'/urllib.parse.unquote(p['rootUri'])).resolve()
 ctx['roots']=roots
 require(set(roots)=={'jni','jni_flutter','jni_util','sqlite3'},'Missing JNI packages')
 inv={}
 for name,base in roots.items():
  if name=='sqlite3':continue
  dest=O/'native-sources'/name;dest.mkdir(parents=True);inv[name]={}
  for f in base.rglob('*'):
   if f.is_file() and (f.name=='CMakeLists.txt' or f.suffix in ('.cmake','.c','.cc','.cpp','.h','.hpp') or f.name in ('pubspec.yaml','build.gradle','build.gradle.kts')) and not any(x in f.relative_to(base).parts for x in ('build','.dart_tool','.gradle','.cxx')):
    rel=f.relative_to(base);t=dest/rel;t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t);inv[name][rel.as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
 write('native-source-manifest.json',inv);require((roots['jni']/'src/CMakeLists.txt').is_file(),'JNI CMake missing')
 ndk=sdk/'ndk/28.2.13676358';clang=ndk/'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe';require(clang.is_file(),'NDK clang missing');run('clang',[str(clang),'--version']);shutil.copyfile(ndk/'source.properties',O/'ndk-source.properties')
 common=['--init-script',str(R/'inspect.gradle'),'-Do01.appRoot='+str(G),'-Do01.toolingRoot='+str(P.Path(i['flutterRoot'])/'packages/flutter_tools/gradle')]
 log=run('effective-config',['cmd.exe','/d','/c','gradlew.bat','--no-daemon','--console=plain','-Dorg.gradle.java.home='+env['JAVA_HOME'],*common,'help'],G,env)
 rows=[json.loads(x.split('=',1)[1]) for x in log.splitlines() if x.startswith('O01_ANDROID=')];write('effective-config.json',rows)
 with zipfile.ZipFile(R/'references/4B31-r2-evidence.zip') as z:
  old=json.loads(z.read(next(n for n in z.namelist() if n.replace('\\','/')=='evidence-4B31/effective-config.json')))
 norm=lambda a:sorted([{k:v for k,v in x.items() if k!='directory'} for x in a],key=lambda x:x['project'])
 require(norm(rows)==norm(old),'Effective config drift');integrity();require(not list(A.rglob('*.apk')) and not list(A.rglob('*.aab')),'Unexpected APK/AAB')
 with zipfile.ZipFile(R/'references/o01-4B32A-remediated-evidence.zip') as z:
  ref=lambda n:z.read(next(x for x in z.namelist() if x.replace(chr(92),'/')=='evidence-4B32A/'+n))
  require(inv==json.loads(ref('native-source-manifest.json')),'JNI source drift')
  oldhash=ref('installed-prerequisites.txt').decode('utf-16')
 for p in [sdk/'platforms/android-35/android.jar',sdk/'cmake/3.22.1/bin/cmake.exe',sdk/'cmake/3.22.1/bin/ninja.exe']:
  require(hashlib.sha256(p.read_bytes()).hexdigest().upper() in oldhash.upper(),'Prerequisite fingerprint drift '+str(p))
 for mode in ('debug','release'):
  run(mode+'-dependencies',['cmd.exe','/d','/c','gradlew.bat','--no-daemon','--console=plain','-Dorg.gradle.java.home='+env['JAVA_HOME'],*common,':app:dependencies','--configuration',mode+'RuntimeClasspath'],G,env)
 require(not list(A.rglob('*.apk')) and not list(A.rglob('*.aab')),'Unexpected APK/AAB before build')
 for mode in ('debug','release'):
  def tree(t):return [l.rstrip() for l in t.splitlines() if l.startswith(('+---','\\---','|    ','     '))]
  require(tree((O/(mode+'-dependencies.txt')).read_text(errors='replace'))==tree((R/'references'/('R2B-'+mode+'-dependencies.txt')).read_text(errors='replace')),'Dependency tree drift '+mode)
 # Snapshot cached build records before invoking release build.
 ctx['before']={str(f):digest(f) for root in roots.values() for f in root.rglob('*') if f.is_file() and f.name in ('CMakeCache.txt','compile_commands.json','build.ninja','.ninja_log','.ninja_deps')}
 write('prebuild-records.json',ctx['before'])
 run('signing-report',['cmd.exe','/d','/c','gradlew.bat','--no-daemon','--console=plain',':app:signingReport'],G,env)
 ctx['preflight']=True
 flutter('apk-build','build','apk','--release','--target-platform','android-arm64','--split-per-abi','--no-pub','--verbose')

def digest(f):
 with f.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
errors=[]
def attempt(label,fn):
 try:return fn()
 except Exception:errors.append({'stage':label,'error':traceback.format_exc()})
def collect():
 records=[]; roots=ctx.get('roots',{})
 locations=[('app-build',A/'build'),('dart-tool',A/'.dart_tool'),('android',G)]+list(roots.items())
 def copy(f,t):
  t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t)
  h=digest(t);require(h==digest(f),'Copy mismatch '+str(f));records.append({'source':str(f),'file':t.relative_to(O).as_posix(),'sha256':h,'classification':('workspace' if f.is_relative_to(A) else ('cached-unchanged' if ctx.get('before',{}).get(str(f))==h else 'cached-new-or-changed; review active invocation'))})
 for label,root in locations:
  for f in root.rglob('*'):
   if not f.is_file():continue
   if f.suffix=='.so' or f.name in ('CMakeCache.txt','build.ninja','compile_commands.json','.ninja_log','.ninja_deps','build_command.txt','configure_command.txt','android_gradle_build.json','native_assets.json','native_assets.yaml','output.json','input.json','stdout.txt','stderr.txt','outputs.json','output-metadata.json','app.dill','kernel_snapshot.d','aot_android_asset_bundle.d','app.so','snapshot_blob.bin') or ('hook' in str(f.relative_to(root)).lower() and f.suffix in ('.json','.log','.txt')):
    attempt(str(f),lambda f=f:copy(f,O/'build-records'/label/f.relative_to(root)))
 hooks=[]
 for f in (A/'.dart_tool/hooks_runner').glob('sqlite3/*/output.json'):
  def hook():
   data=json.loads(f.read_text()); inp=json.loads(f.with_name('input.json').read_text()); compiler=inp['config']['extensions']['code_assets']['c_compiler']; expected=ctx['sdk']/'ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin'
   for j,a in enumerate(data['assets']):
    p=P.Path(a['encoding']['file']); t=O/'selected-sqlite'/f.parent.name/str(j)/p.name;copy(p,t)
    hooks.append({'input':inp,'output':data,'sha256':digest(t),'file':t.relative_to(O).as_posix(),'compiler_match':all(P.Path(compiler[k]).resolve()==(expected/v).resolve() for k,v in {'cc':'clang.exe','ar':'llvm-ar.exe','ld':'ld.lld.exe'}.items())})
  attempt('sqlite hook '+str(f),hook)
 write('sqlite-hooks.json',hooks);write('build-records.json',records)
 apks=list((A/'build/app/outputs/flutter-apk').glob('*.apk')); results=[]
 write('all-apk-paths.json',[str(p) for p in A.rglob('*.apk')])
 for j,apk in enumerate(apks):
  def inspect():
   dest=O/'apks'/apk.name;dest.parent.mkdir(exist_ok=True);shutil.copyfile(apk,dest);require(digest(dest)==digest(apk),'APK copy mismatch'); libs=[]; result={'name':apk.name,'sha256':digest(dest),'libs':libs};results.append(result)
   sdk=ctx['sdk']; tools=sdk/'build-tools/36.0.0'; readelf=sdk/'ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-readelf.exe'
   for name,args in [('zipalign',[str(tools/'zipalign.exe'),'-c','-P','16','-v','4',str(dest)]),('signature',['cmd.exe','/d','/c',str(tools/'apksigner.bat'),'verify','--verbose','--print-certs',str(dest)]),('manifest',[str(tools/'aapt.exe'),'dump','badging',str(dest)]),('manifest-xml',[str(tools/'aapt.exe'),'dump','xmltree',str(dest),'AndroidManifest.xml'])]:
    attempt(name,lambda:run(name+'-'+str(j),args,env=ctx['env'],strict=False))
   with zipfile.ZipFile(dest) as z:
    result['crc_ok']=z.testzip() is None;result['unique']=len(z.namelist())==len(set(z.namelist()))
    for k,n in enumerate(z.namelist()):
     if not n.endswith('.so'):continue
     def lib():
      t=O/'apk-native'/str(j)/(str(k)+'.so');t.parent.mkdir(parents=True,exist_ok=True);t.write_bytes(z.read(n));info=z.getinfo(n)
      with dest.open('rb') as stream:
       stream.seek(info.header_offset+26);a,b=__import__('struct').unpack('<HH',stream.read(4))
      offset=info.header_offset+30+a+b
      libs.append({'name':n,'sha256':digest(t),'size':t.stat().st_size,'compression':info.compress_type,'offset':offset,'file':t.relative_to(O).as_posix()})
      run('elf-'+str(j)+'-'+str(k),[str(readelf),'-h','-l','-d',str(t)],strict=False)
     attempt(n,lib)
  attempt(str(apk),inspect)
 write('apk-inventory.json',results)
 expected={'lib/arm64-v8a/'+n for n in ('libapp.so','libdartjni.so','libflutter.so','libsqlite3.so')}; published='0c2d3bfc8c87abceb21ed72a4bb49964121c5fe1a8ef3848d83ba907d01b6161'
 checks={'build':status.get('apk-build')==0,'abi':len(results)==1 and {x['name'] for x in results[0]['libs']}==expected and len(results[0]['libs'])==4,'apk_integrity':bool(results) and all(x['crc_ok'] and x['unique'] for x in results),'hook':bool(hooks) and all(x['compiler_match'] and x['sha256']==published and x['output']['status']=='success' for x in hooks),'zip_offsets':bool(results) and all(x['compression']==0 and x['offset']%16384==0 for a in results for x in a['libs'])}
 # Preserve all candidate APKs, but acceptance requires the Flutter output inventory.
 checks['release_manifest']=False
 checks['signature']=False
 if len(results)==1:
  bad=(O/'manifest-0.txt').read_text(errors='replace') if (O/'manifest-0.txt').exists() else ''
  sig=(O/'signature-0.txt').read_text(errors='replace') if (O/'signature-0.txt').exists() else ''
  checks['release_manifest']=all(v in bad for v in ("versionCode='2001'","sdkVersion:'24'","targetSdkVersion:'36'","native-code: 'arm64-v8a'")) and 'application-debuggable' not in bad
  checks['signature']=status.get('signature-0')==0 and 'CN=Android Debug' in sig
 checks['elf_reports']=bool(results) and all(status.get('elf-0-'+str(k))==0 for k,n in enumerate(zipfile.ZipFile(O/'apks'/results[0]['name']).namelist()) if n.endswith('.so'))
 write('machine-checks.json',checks)
 return checks

def archive():
 files={f.relative_to(O).as_posix():digest(f) for f in O.rglob('*') if f.is_file()};write('archive-manifest.json',files)
 dest=R/'o01-4B33-evidence.zip'
 with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED,allowZip64=True) as z:
  for n in sorted(set(files)|{'archive-manifest.json'}):z.write(O/n,n)
 with zipfile.ZipFile(dest) as z:
  require(z.testzip() is None,'CRC failure');require(len(z.namelist())==len(set(n.casefold() for n in z.namelist())),'Duplicate paths');require(set(z.namelist())==set(files)|{'archive-manifest.json'},'Membership mismatch')
  for n,h in files.items():
   with z.open(n) as f:require(hashlib.file_digest(f,'sha256').hexdigest()==h,'Archive hash mismatch '+n)
  for r in json.loads(z.read('build-records.json')) if 'build-records.json' in files else []:require(files.get(r['file'])==r['sha256'],'Record missing '+r['file'])

attempt('preflight/build',main)
checks=attempt('collection',collect) or {}
attempt('post-integrity',integrity)
write('errors.json',errors)
write('review.json',{'AR33-'+str(i).zfill(2):'REVIEW REQUIRED' for i in range(1,16)}|{'machine_checks':checks,'closure':'NOT APPROVED'})
archive()
if errors or not checks or not all(checks.values()) or any(v!=0 for v in status.values()):sys.exit(1)
