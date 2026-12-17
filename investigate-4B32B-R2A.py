import pathlib as P, subprocess as S, json, hashlib, os, re, shutil, traceback, urllib.parse, sys, zipfile
R=P.Path(__file__).resolve().parent; A=R/'app'; G=A/'android'; O=R/'evidence-4B32B-R2A'; O.mkdir(); B=json.loads((R/'baseline.json').read_text()); M=json.loads((R/'manifest-4B32B.json').read_text()); status={}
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
 i=json.loads(run('flutter',['cmd.exe','/d','/c','flutter','--version','--machine']));require(all(i.get(k)==v for k,v in B['sdk'].items()),'SDK mismatch')
 doctor=run('doctor',['cmd.exe','/d','/c','flutter','doctor','-v']);sdk=P.Path(re.search(r'Android SDK at\s+(.+)',doctor)[1].strip());root=P.Path(i['flutterRoot']);
 records=[]
 for base in [root/'packages/flutter_tools/lib',root/'packages/flutter_tools/gradle']:
  for f in base.rglob('*'):
   if f.is_file() and f.suffix in ('.dart','.kt','.groovy','.kts'):
    txt=f.read_text(encoding='utf-8',errors='replace')
    if re.search(r'abiFilters|target-platform|ndkVersion|ndkPath|androidNdk|AndroidNdk|clang\.exe|CCompilerConfig|cCompiler',txt):
     t=O/'flutter-source'/f.relative_to(root);t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t);records.append({'path':t.relative_to(O).as_posix(),'sha256':hashlib.sha256(t.read_bytes()).hexdigest()})
 write('source-records.json',records);require(records,'No SDK source records')
 ndks=[]
 for n in sorted((sdk/'ndk').iterdir()):
  if not n.is_dir():continue
  props=n/'source.properties'; tools=[]
  for name in ['clang.exe','clang++.exe','llvm-ar.exe','ld.lld.exe','llvm-strip.exe']:
   f=n/'toolchains/llvm/prebuilt/windows-x86_64/bin'/name
   if f.is_file():tools.append({'path':str(f),'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
  ndks.append({'path':str(n),'properties':props.read_text() if props.is_file() else None,'tools':tools})
 write('ndk-inventory.json',ndks)
 write('environment.json',{k:os.environ.get(k) for k in ['ANDROID_HOME','ANDROID_SDK_ROOT','ANDROID_NDK_HOME','ANDROID_NDK_ROOT','NDK_HOME','FLUTTER_ROOT']})
 run('build-help',['cmd.exe','/d','/c','flutter','build','apk','--help','--verbose']);integrity()
 write('review.json',{'scope':'read-only discovery; no build or configuration amendment','acceptance':'INDEPENDENT REVIEW REQUIRED'})

def archive():
 files={f.relative_to(O).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in O.rglob('*') if f.is_file()}
 write('archive-manifest.json',files)
 dest=R/'o01-4B32B-R2A-evidence.zip'
 with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED) as z:
  for f in O.rglob('*'):
   if f.is_file():z.write(f,f.relative_to(O).as_posix())
 with zipfile.ZipFile(dest) as z:
  require(z.testzip() is None,'ZIP CRC failure');require(len(z.namelist())==len(set(n.casefold() for n in z.namelist())),'Duplicate paths');require(set(z.namelist())==set(files)|{'archive-manifest.json'},'Archive membership mismatch')
  for n,h in files.items():require(hashlib.sha256(z.read(n)).hexdigest()==h,'Archive hash mismatch '+n)
try:
 main()
except Exception:
 (O/'failure.txt').write_text(traceback.format_exc());raise
finally:
 archive()
