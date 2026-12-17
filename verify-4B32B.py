import pathlib as P, subprocess as S, json, hashlib, os, re, shutil, traceback, urllib.parse, sys, zipfile
R=P.Path(__file__).resolve().parent; A=R/'app'; G=A/'android'; O=R/'evidence-4B32B'; O.mkdir(); B=json.loads((R/'baseline.json').read_text()); M=json.loads((R/'manifest-4B32B.json').read_text()); status={}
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
def main():
 require(os.name=='nt','Windows only');integrity()
 require(not (A/'build').exists() and not (G/'app/.cxx').exists(),'Use fresh extraction')
 def flutter(n,*a): return run(n,['cmd.exe','/d','/c','flutter',*a],A)
 i=json.loads(flutter('flutter','--version','--machine'));require(all(i.get(k)==v for k,v in B['sdk'].items()),'SDK mismatch')
 doctor=flutter('doctor','doctor','-v');sdk=P.Path(re.search(r'Android SDK at\s+(.+)',doctor)[1].strip());java=P.Path(re.search(r'Java binary at:\s*(.+)',doctor)[1].strip());java=java if java.exists() else java.with_suffix('.exe');env=os.environ.copy();env.update(JAVA_HOME=str(java.parent.parent),ANDROID_HOME=str(sdk),ANDROID_SDK_ROOT=str(sdk));env['PATH']=str(java.parent)+os.pathsep+env['PATH'];require('21.0.10' in run('java',[str(java),'-version']),'Java mismatch')
 # Local machine metadata only; never edit Gradle configuration.
 (G/'local.properties').write_text('flutter.sdk='+str(i['flutterRoot']).replace('\\','/')+'\nsdk.dir='+str(sdk).replace('\\','/')+'\n')
 flutter('resolve','pub','get','--enforce-lockfile');integrity()
 pc=json.loads((A/'.dart_tool/package_config.json').read_text()); roots={}
 for p in pc['packages']:
  if p['name'] in ('jni','jni_flutter','jni_util','sqlite3'):
   u=urllib.parse.urlparse(p['rootUri']); roots[p['name']]=P.Path(urllib.parse.unquote(u.path).lstrip('/') if u.scheme=='file' else A/'.dart_tool'/urllib.parse.unquote(p['rootUri'])).resolve()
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
 # Configuration may create build directories; reject preexisting APK/AAB, not empty/generated directories.
 require(not list(A.rglob('*.apk')) and not list(A.rglob('*.aab')),'Unexpected APK/AAB before build')
 flutter('apk-build','build','apk','--debug','--target-platform','android-x64','--no-pub','--verbose')
 integrity()
 apk=A/'build/app/outputs/flutter-apk/app-debug.apk';require(apk.is_file(),'Expected APK missing');shutil.copyfile(apk,O/'app-debug.apk')
 write('apk-sha256.json',{'sha256':hashlib.sha256(apk.read_bytes()).hexdigest()})
 # Collect build records and intermediate libraries, including package-local native build output.
 inventory=[]
 for label,root in [('app-build',A/'build'),('dart-tool',A/'.dart_tool'),('android',G),('jni',roots['jni']),('jni-flutter',roots['jni_flutter'])]:
  for f in root.rglob('*'):
   if not f.is_file():continue
   if f.suffix=='.so' or f.name in ('CMakeCache.txt','build.ninja','compile_commands.json','build_command.txt','configure_command.txt','android_gradle_build.json','native_assets.json','native_assets.yaml','output.json','input.json','stdout.txt','stderr.txt') or ('hook' in str(f.relative_to(root)).lower() and f.suffix in ('.json','.log','.txt')):
    t=O/'build-records'/label/f.relative_to(root);t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t);inventory.append({'source':str(f),'file':t.relative_to(O).as_posix(),'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
 write('build-records.json',inventory)
 tools=sdk/'build-tools/36.0.0';readelf=clang.with_name('llvm-readelf.exe')
 run('zipalign',[str(tools/'zipalign.exe'),'-c','-P','16','-v','4',str(apk)],strict=False)
 run('signature',['cmd.exe','/d','/c',str(tools/'apksigner.bat'),'verify','--verbose','--print-certs',str(apk)],env=env,strict=False)
 run('manifest',[str(tools/'aapt.exe'),'dump','badging',str(apk)],strict=False)
 libs=[]
 with zipfile.ZipFile(apk) as z:
  require(z.testzip() is None,'APK CRC failure')
  for j,n in enumerate(z.namelist()):
   if not n.endswith('.so'):continue
   require(n.startswith('lib/x86_64/') and len(n.split('/'))==3,'Unexpected native ABI/path '+n)
   t=O/'apk-native'/n;t.parent.mkdir(parents=True,exist_ok=True);t.write_bytes(z.read(n));libs.append({'name':n,'sha256':hashlib.sha256(t.read_bytes()).hexdigest(),'size':t.stat().st_size,'compression':z.getinfo(n).compress_type})
   run('elf-'+str(j),[str(readelf),'-h','-l','-d',str(t)],strict=False)
 write('apk-native.json',libs);require(libs,'No native libraries')
 expected='949965f0eba976f707ae364cdcb42c342b5f0626081f8d7f0378fb7b52848772'
 write('review.json',{'AB32-01':'input hashes checked','AB32-02':'review actual CMakeCache and compiler commands','AB32-03':'APK assembled','AB32-04':'review hook invocation and output','AB32-05':'expected published SHA256 '+expected,'AB32-06':'review intermediate and APK hashes','AB32-07':'inventory collected','AB32-08':'review JNI commands and outputs','AB32-09':'review ELF headers and segments','AB32-10':'review ELF dependencies','AB32-11':status['zipalign'],'AB32-12':'review manifest and signature','AB32-13':'compare dependency reports with R2','AB32-14':'only debug x64 build requested; no install/runtime','closure':'INDEPENDENT REVIEW REQUIRED'})
 require(all(v==0 for k,v in status.items()),'One or more inspection commands failed')
try:main()
except Exception:(O/'failure.txt').write_text(traceback.format_exc());raise
