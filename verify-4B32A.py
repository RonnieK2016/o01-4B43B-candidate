import pathlib as P, subprocess as S, json, hashlib, os, re, shutil, traceback, urllib.parse, sys, zipfile
R=P.Path(__file__).resolve().parent; A=R/'app'; G=A/'android'; O=R/'evidence-4B32A'; O.mkdir(); B=json.loads((R/'baseline.json').read_text()); M=json.loads((R/'manifest-4B32A.json').read_text()); status={}
def write(n,x): (O/n).write_text(json.dumps(x,indent=2),encoding='utf-8')
def require(x,m):
 if not x: raise RuntimeError(m)
def integrity():
 for n,h in M.items(): require(hashlib.sha256((R/n).read_bytes()).hexdigest()==h,'Changed '+n)
def run(n,args,cwd=R,env=None,strict=True):
 status[n]='RUNNING';write('status.json',status)
 with (O/(n+'.txt')).open('wb') as f:
  p=S.Popen(args,cwd=cwd,env=env,stdout=f,stderr=S.STDOUT)
  try: code=p.wait(timeout=600)
  except S.TimeoutExpired:
   status[n]='UNRESOLVED_EXTERNAL_DEADLINE';write('status.json',status);S.run(['taskkill','/PID',str(p.pid),'/T','/F'],timeout=30);raise
 status[n]=code;write('status.json',status)
 if strict: require(code==0,n+' failed')
 return (O/(n+'.txt')).read_text(encoding='utf-8-sig',errors='replace')
def main():
 require(os.name=='nt','Windows only');integrity()
 def flutter(n,*a): return run(n,['cmd.exe','/d','/c','flutter',*a],A)
 i=json.loads(flutter('flutter','--version','--machine'));require(all(i.get(k)==v for k,v in B['sdk'].items()),'SDK mismatch')
 doctor=flutter('doctor','doctor','-v');sdk=P.Path(re.search(r'Android SDK at\s+(.+)',doctor)[1].strip());java=P.Path(re.search(r'Java binary at:\s*(.+)',doctor)[1].strip());java=java if java.exists() else java.with_suffix('.exe');env=os.environ.copy();env.update(JAVA_HOME=str(java.parent.parent),ANDROID_HOME=str(sdk),ANDROID_SDK_ROOT=str(sdk));env['PATH']=str(java.parent)+os.pathsep+env['PATH'];require('21.0.10' in run('java',[str(java),'-version']),'Java mismatch')
 # Local machine metadata only; never edit Gradle configuration.
 (G/'local.properties').write_text('flutter.sdk='+str(i['flutterRoot']).replace('\\','/')+'\nsdk.dir='+str(sdk).replace('\\','/')+'\n')
 flutter('resolve','pub','get','--enforce-lockfile');integrity()
 pc=json.loads((A/'.dart_tool/package_config.json').read_text()); roots={}
 for p in pc['packages']:
  if p['name'] in ('jni','jni_flutter','jni_util'):
   u=urllib.parse.urlparse(p['rootUri']); roots[p['name']]=P.Path(urllib.parse.unquote(u.path).lstrip('/') if u.scheme=='file' else A/'.dart_tool'/urllib.parse.unquote(p['rootUri'])).resolve()
 require(set(roots)=={'jni','jni_flutter','jni_util'},'Missing JNI packages')
 inv={}
 for name,base in roots.items():
  dest=O/'native-sources'/name;dest.mkdir(parents=True);inv[name]={}
  for f in base.rglob('*'):
   if f.is_file() and (f.name=='CMakeLists.txt' or f.suffix in ('.cmake','.c','.cc','.cpp','.h','.hpp') or f.name in ('pubspec.yaml','build.gradle','build.gradle.kts')) and not any(x in f.relative_to(base).parts for x in ('build','.dart_tool','.gradle','.cxx')):
    rel=f.relative_to(base);t=dest/rel;t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t);inv[name][rel.as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
 write('native-source-manifest.json',inv);require((roots['jni']/'src/CMakeLists.txt').is_file(),'JNI CMake missing')
 ndk=sdk/'ndk/28.2.13676358';clang=ndk/'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe';require(clang.is_file(),'NDK clang missing');run('clang',[str(clang),'--version']);shutil.copyfile(ndk/'source.properties',O/'ndk-source.properties')
 inventory={k:[str(p) for p in sorted((sdk/k).glob('*'))] for k in ('platforms','build-tools','ndk','cmake','cmdline-tools')};write('sdk-inventory.json',inventory)
 managers=list((sdk/'cmdline-tools').glob('*/bin/sdkmanager.bat'));require(managers,'sdkmanager missing');manager=sorted(managers)[-1];run('sdkmanager-list',['cmd.exe','/d','/c',str(manager),'--list','--sdk_root='+str(sdk)],env=env)
 candidates=set((sdk/'cmake').glob('*/bin/cmake.exe'));p=shutil.which('cmake');
 if p: candidates.add(P.Path(p))
 for base in [P.Path(os.environ.get('ProgramFiles','C:/Program Files')),P.Path(os.environ.get('ProgramFiles(x86)','C:/Program Files (x86)'))]:
  candidates.update(base.glob('CMake/bin/cmake.exe'));candidates.update(base.glob('Microsoft Visual Studio/*/*/Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe'))
 rows=[]
 for j,p in enumerate(sorted(candidates)):
  rows.append({'path':str(p),'version':run('cmake-'+str(j),[str(p),'--version'],strict=False),'ninja':str(p.with_name('ninja.exe')) if p.with_name('ninja.exe').is_file() else None})
  if p.with_name('ninja.exe').is_file():run('ninja-'+str(j),[str(p.with_name('ninja.exe')),'--version'],strict=False)
 write('cmake-candidates.json',rows)
 # Inspect installed AGP implementation without executing native build tasks.
 cache=P.Path(os.environ.get('GRADLE_USER_HOME',str(P.Path.home()/'.gradle')))/'caches/modules-2/files-2.1/com.android.tools.build'
 hits=[]
 for jar in cache.glob('*/9.3.1/*/*.jar'):
  with zipfile.ZipFile(jar) as z:
   for n in z.namelist():
    if n.endswith('.class') and ('Cmake' in n or 'CMake' in n) and any(x in n.lower() for x in ('locator','version','install','sdk','resolve','find','default')): hits.append({'jar':str(jar),'class':n[:-6].replace('/','.')})
 write('agp-cmake-classes.json',hits)
 javap=java.with_name('javap.exe');require(javap.is_file(),'javap missing')
 for j,h in enumerate(hits):run('agp-cmake-'+str(j),[str(javap),'-p','-c','-constants','-classpath',h['jar'],h['class']],strict=False)
 common=['--init-script',str(R/'inspect.gradle'),'-Do01.appRoot='+str(G),'-Do01.toolingRoot='+str(P.Path(i['flutterRoot'])/'packages/flutter_tools/gradle')]
 log=run('effective-config',['cmd.exe','/d','/c','gradlew.bat','--no-daemon','--console=plain','-Dorg.gradle.java.home='+env['JAVA_HOME'],*common,'help'],G,env)
 rows=[json.loads(x.split('=',1)[1]) for x in log.splitlines() if x.startswith('O01_ANDROID=')];write('effective-config.json',rows)
 with zipfile.ZipFile(R/'references/4B31-r2-evidence.zip') as z:
  old=json.loads(z.read(next(n for n in z.namelist() if n.replace('\\','/')=='evidence-4B31/effective-config.json')))
 norm=lambda a:sorted([{k:v for k,v in x.items() if k!='directory'} for x in a],key=lambda x:x['project'])
 require(norm(rows)==norm(old),'Effective config drift');integrity();require(not list(A.rglob('*.apk')) and not list(A.rglob('*.aab')),'Unexpected APK/AAB')
 write('readiness.json',{'platform35_android_jar':(sdk/'platforms/android-35/android.jar').is_file(),'cmake_candidates':len(candidates),'agp_classes':len(hits),'effective_cmake':'UNRESOLVED: requires review of AGP selection evidence','sdk':str(sdk),'sdkmanager':str(manager),'ndk':str(ndk)})
 (O/'review-required.txt').write_text('Discovery completed; not build readiness approval. No native compilation requested.')
try:main()
except Exception:(O/'failure.txt').write_text(traceback.format_exc());raise
