import pathlib as P, subprocess as S, json, hashlib, os, shutil, sys, re, traceback, urllib.parse
R=P.Path(__file__).resolve().parent; A=R/'app'; O=R/'evidence-4B31'; O.mkdir(exist_ok=False)
B=json.loads((R/'baseline.json').read_text()); M=json.loads((R/'manifest-4B31.json').read_text()); status={}; findings=[]
def save(): (O/'status.json').write_text(json.dumps(status,indent=2))
def require(x,msg):
 if not x: raise RuntimeError(msg)
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def integrity():
 for k,v in M.items(): require((R/k).is_file() and digest(R/k)==v,'Changed input '+k)
def run(n,args,cwd=R,env=None,timeout=600):
 status[n]='RUNNING'; save()
 with (O/(n+'.txt')).open('wb') as f:
  p=S.Popen(args,cwd=cwd,env=env,stdout=f,stderr=S.STDOUT)
  try: code=p.wait(timeout=timeout)
  except S.TimeoutExpired:
   status[n]='UNRESOLVED_EXTERNAL_DEADLINE'; save()
   try: S.run(['taskkill','/PID',str(p.pid),'/T','/F'],stdout=f,stderr=f,timeout=30,check=True); p.wait(timeout=30)
   finally: save()
   raise RuntimeError('Deadline '+n)
 status[n]=code; save(); require(code==0,n+' failed'); return (O/(n+'.txt')).read_text(encoding='utf-8-sig',errors='replace')
def flutter(n,*args,cwd=A): return run(n,['cmd.exe','/d','/c','flutter',*args],cwd)
def main():
 require(os.name=='nt','Windows only'); integrity(); require(not (A/'android').exists(),'Fresh extraction required')
 identity=json.loads(flutter('flutter','--version','--machine'))
 checks={k:{'expected':v,'observed':identity.get(k),'match':identity.get(k)==v} for k,v in B['sdk'].items()}
 (O/'sdk-identity.json').write_text(json.dumps(checks,indent=2))
 require(all(x['match'] for x in checks.values()),'SDK mismatch: '+', '.join(k for k,x in checks.items() if not x['match']))
 require('Dart SDK version: 3.14.3 ' in run('dart',['cmd.exe','/d','/c','dart','--version']),'Dart mismatch')
 doctor=flutter('doctor','doctor','-v'); flutter('config','config','--list')
 # Use Flutter-selected Java, not the shell default. No global config changes.
 j=re.search(r'Java binary at:\s*(.+)',doctor); s=re.search(r'Android SDK at\s+(.+)',doctor)
 require(j and s,'Cannot identify Flutter Java/SDK from doctor')
 java=P.Path(j[1].strip()); java=java if java.exists() else java.with_suffix('.exe'); sdk=P.Path(s[1].strip()); require(java.is_file() and sdk.is_dir(),'Java/SDK missing')
 env=os.environ.copy(); env['JAVA_HOME']=str(java.parent.parent); env['PATH']=str(java.parent)+os.pathsep+env.get('PATH',''); env['ANDROID_HOME']=str(sdk); env['ANDROID_SDK_ROOT']=str(sdk)
 require('21.0.10' in run('java',[str(java),'-version'],env=env),'Java mismatch')
 # Generate in disposable sibling; never run create over verified app.
 scaffold=R/'scaffold-generated'; require(not scaffold.exists(),'Fresh scaffold required')
 flutter('create','create','--platforms=android','--no-pub','--project-name=o01_flutter_feasibility','--org=org.example.o01',str(scaffold),cwd=R)
 require((scaffold/'android').is_dir() and not (scaffold/'ios').exists(),'Scaffold scope mismatch')
 shutil.copytree(scaffold/'android',A/'android'); integrity()
 flutter('resolve','pub','get','--enforce-lockfile'); integrity()
 require(digest(A/'pubspec.lock')==B['lock_sha256'],'Lock changed')
 flutter('deps','pub','deps','--json'); shutil.copyfile(A/'pubspec.lock',O/'flutter.lock')
 plugins=A/'.flutter-plugins-dependencies'; require(plugins.is_file(),'Plugin inventory missing'); shutil.copyfile(plugins,O/'flutter-plugins-dependencies.json')
 # Capture actual plugin source configuration, including FFI-only package metadata.
 pc=json.loads((A/'.dart_tool/package_config.json').read_text()); inv=[]
 for pkg in pc['packages']:
  uri=urllib.parse.urlparse(pkg['rootUri']); base=P.Path(urllib.parse.unquote(uri.path).lstrip('/') if uri.scheme=='file' else A/'.dart_tool'/urllib.parse.unquote(pkg['rootUri'])); base=base.resolve()
  if pkg['name'] not in ('path_provider_android','jni','jni_flutter','jni_util','sqlite3','path_provider_foundation','objective_c'): continue
  dest=O/'plugin-sources'/pkg['name']; dest.mkdir(parents=True)
  for rel in ['pubspec.yaml','android/build.gradle','android/build.gradle.kts','android/settings.gradle','android/settings.gradle.kts','android/src/main/AndroidManifest.xml','android/gradle.properties','hook/build.dart']:
   f=base/rel
   if f.is_file(): shutil.copyfile(f,dest/rel.replace('/','__'))
  inv.append({'name':pkg['name'],'path':str(base),'files':[x.name for x in dest.iterdir()]})
 (O/'plugin-inventory.json').write_text(json.dumps(inv,indent=2))
 for name in ['platforms','build-tools','ndk','cmake']:
  (O/('sdk-'+name+'.json')).write_text(json.dumps(sorted(x.name for x in (sdk/name).iterdir()) if (sdk/name).is_dir() else [],indent=2))
 # Gradle wrapper and configuration only. Explicit Java for direct wrapper invocation.
 G=A/'android'; wrapper=G/'gradlew.bat'; require(wrapper.is_file(),'Missing wrapper')
 def gradle(n,*args): return run(n,['cmd.exe','/d','/c','gradlew.bat','--no-daemon','--console=plain','-Dorg.gradle.java.home='+env['JAVA_HOME'],*args],G,env,900)
 gradle('gradle-version','--version')
 common=['--init-script',str(R/'inspect.gradle'),'-Do01.appRoot='+str(G),'-Do01.toolingRoot='+str(P.Path(identity['flutterRoot'])/'packages/flutter_tools/gradle')]
 log=gradle('effective-config',*common,'help'); rows=[json.loads(x.split('=',1)[1]) for x in log.splitlines() if x.startswith('O01_ANDROID=')]; require(any(x['project']==':app' for x in rows),'No effective app config')
 (O/'effective-config.json').write_text(json.dumps(rows,indent=2)); app=next(x for x in rows if x['project']==':app')
 for k in ['compileSdk','targetSdk','minSdk','ndkVersion','buildTools']:
  if str(app.get(k))!=str(B['android'][k]): findings.append({'field':k,'baseline':B['android'][k],'observed':app.get(k)})
 if 'O01_JAVA=21.0.10' not in log: findings.append({'field':'Gradle JVM','observed':'See effective-config.txt'})
 (O/'comparison.json').write_text(json.dumps(findings,indent=2))
 gradle('projects',*common,'projects'); gradle('build-environment',*common,':app:buildEnvironment')
 for variant in ['debug','release']:
  gradle(variant+'-dependencies',*common,':app:dependencies','--configuration',variant+'RuntimeClasspath')
 integrity(); require(not list(A.rglob('*.apk')) and not list(A.rglob('*.aab')),'Unexpected APK/AAB'); require(not list(scaffold.rglob('*.apk')),'Unexpected scaffold APK')
 (O/'review-required.txt').write_text('Configuration collection completed; review all differences, dependency resolution failures in reports, and unavailable fields. No APK tasks requested. Not approval.')
try: main()
except Exception:
 (O/'failure.txt').write_text(traceback.format_exc()); raise
