import pathlib, subprocess, json, hashlib, re, sys, shutil
root=pathlib.Path(__file__).resolve().parent; app=root/'app'; core=root/'core'; out=root/'evidence-4B2'; out.mkdir()
status={}
def fingerprints():
    return {str(p.relative_to(root)).replace('\\','/'):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and not any(x in ('.dart_tool','build','__pycache__','evidence-4B2') for x in p.relative_to(root).parts) and p not in (app/'pubspec.lock',root/'input-manifest.json')}

def save(): (out/'status.json').write_text(json.dumps(status,indent=2))
def deadline_failure(name, terminate):
    status[name]='UNRESOLVED_EXTERNAL_DEADLINE'; save()
    try: terminate()
    finally: save()
def run(name,args,cwd=app):
    with (out/(name+'.txt')).open('wb') as f:
        p=subprocess.Popen(['cmd.exe','/d','/c',*args],cwd=cwd,stdout=f,stderr=subprocess.STDOUT)
        try: code=p.wait(timeout=180)
        except subprocess.TimeoutExpired:
            def terminate():
                subprocess.run(['taskkill','/PID',str(p.pid),'/T','/F'],stdout=f,stderr=f,timeout=30,check=True); p.wait(timeout=30)
            deadline_failure(name,terminate)
            raise RuntimeError('Deadline; no native rollback claim')
    status[name]=code; save()
    if code: raise RuntimeError(name+' failed')
    return (out/(name+'.txt')).read_text(encoding='utf-8-sig')
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def lock(path):
    # Pub-generated lockfile subset; reject missing identity fields for hosted packages.
    result={}; current=None
    for line in path.read_text().splitlines():
        if line and not line.startswith((' ','#')): current=None
        m=re.fullmatch(r'  ([\w]+):',line)
        if m: current=m[1]; result[current]={}
        elif current:
            m=re.fullmatch(r'    (source|version):\s*(.+)|      (sha256|url|name):\s*(.+)',line)
            if m: result[current][m[1] or m[3]]=(m[2] or m[4]).strip('"\'')
    return result
manifest=json.loads((root/'input-manifest.json').read_text())
require(all(fingerprints().get(k)==v for k,v in manifest.items()),'Input fingerprint mismatch')
identity=json.loads(run('flutter',['flutter','--version','--machine']))
for k,v in {'frameworkVersion':'3.50.3','dartSdkVersion':'3.14.3','frameworkRevision':'493b58a7f990b9f69491a0116208c713946ece77','engineRevision':'95122026668d749d712dbdb069255e7385e5029f','engineContentHash':'c2f14115add05f48beb96e5b5fbd13086b6e8dd7'}.items(): require(identity.get(k)==v,'SDK mismatch '+k)
require('Dart SDK version: 3.14.3 ' in run('dart',['dart','--version']),'Dart mismatch')
# Seed candidate with historical lock; resolution may change it, never the reference.
require(not (app/'pubspec.lock').exists(),'Use fresh extraction')
shutil.copyfile(root/'reviewed-candidate.lock',app/'pubspec.lock')
run('resolve',['flutter','pub','get','--enforce-lockfile']); require((app/'pubspec.lock').read_bytes()==(root/'reviewed-candidate.lock').read_bytes(),'Candidate lock changed'); shutil.copyfile(app/'pubspec.lock',out/'flutter.lock'); shutil.copyfile(core/'pubspec.lock',out/'standalone.lock')
a,b=lock(core/'pubspec.lock'),lock(app/'pubspec.lock'); delta={k:{'standalone':a.get(k),'flutter':b.get(k)} for k in sorted(a.keys()|b.keys()) if a.get(k)!=b.get(k)}
(out/'lock-delta.json').write_text(json.dumps(delta,indent=2))
for k in a: require(a[k]==b.get(k),'Existing dependency identity changed '+k)
require(len(a)==27 and len(b)==58,'Unexpected graph size')
run('deps',['flutter','pub','deps']); run('locked-resolve',['flutter','pub','get','--enforce-lockfile']); require((app/'pubspec.lock').read_bytes()==(out/'flutter.lock').read_bytes(),'Lock changed')
run('analyze',['flutter','analyze','--no-pub']); run('test',['flutter','test','--no-pub'])
require((app/'pubspec.lock').read_bytes()==(root/'reviewed-candidate.lock').read_bytes(),'Final lock changed')
require(all(fingerprints().get(k)==v for k,v in manifest.items()),'Final input fingerprint mismatch')
def injected_failure():
    require(json.loads((out/'status.json').read_text())['FA-T18']=='UNRESOLVED_EXTERNAL_DEADLINE','Status not persisted before termination')
    raise OSError('injected termination failure')
try: deadline_failure('FA-T18',injected_failure)
except OSError: pass
else: raise RuntimeError('Expected injected termination failure')
require(json.loads((out/'status.json').read_text())['FA-T18']=='UNRESOLVED_EXTERNAL_DEADLINE','Status lost')
(out/'FA-T18.txt').write_text('PASS FA-T18: synthetic termination failure')
(out/'review-required.txt').write_text('Candidate resolution and tests completed; all dependency deltas require independent approval. No mobile builds.')
