import subprocess, pathlib, json, hashlib, sys, zipfile, re
root=pathlib.Path(__file__).resolve().parent
out=root/'evidence-remediated';out.mkdir(exist_ok=False)
status={}
expected_order=json.loads((root/'expected-order.json').read_text())
def require(condition,message):
    if not condition: raise RuntimeError(message)
def stage(name,args,cwd=root,seconds=180,expect_timeout=False):
    with (out/(name+'.txt')).open('wb') as f:
        p=subprocess.Popen(args,cwd=cwd,stdout=f,stderr=subprocess.STDOUT)
        try: code=p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            kill=subprocess.run(['taskkill','/PID',str(p.pid),'/T','/F'],stdout=f,stderr=f,timeout=30)
            f.write(f'\ntermination exit={kill.returncode}\n'.encode()); f.flush()
            p.wait(timeout=30)
            code='UNRESOLVED_EXTERNAL_DEADLINE'
    status[name]=code;(out/'status.json').write_text(json.dumps(status,indent=2))
    if expect_timeout:
        require(code=='UNRESOLVED_EXTERNAL_DEADLINE' and kill.returncode==0, 'deadline negative control failed')
        return ''
    if code!=0: raise RuntimeError(f'{name}: {code}; stop, inspect evidence')
    return (out/(name+'.txt')).read_text(encoding='utf-8-sig',errors='replace')
def dart(name,*args,cwd=root):return stage(name,['cmd.exe','/d','/c','dart',*args],cwd)
manifest={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [p for p in root.rglob('*') if p.is_file() and out not in p.parents and '.dart_tool' not in p.parts and '__pycache__' not in p.parts]}
(out/'source-hashes.json').write_text(json.dumps(manifest,indent=2))
identity=json.loads(stage('flutter',['cmd.exe','/d','/c','flutter','--version','--machine']))
for key,value in {'frameworkVersion':'3.50.3','dartSdkVersion':'3.14.3','frameworkRevision':'493b58a7f990b9f69491a0116208c713946ece77','engineRevision':'95122026668d749d712dbdb069255e7385e5029f'}.items(): require(identity.get(key)==value, f'SDK mismatch: {key}')
require('Dart SDK version: 3.14.3 ' in dart('version','--version'),'Dart version mismatch');dart('resolve','pub','get','--enforce-lockfile');dart('deps','pub','deps');dart('analyze','analyze')
for name,prefix,count in [('security','S2',13),('sqlite','',0),('drift','',0),('transaction','T2',13),('reservation','R2',7),('coordinator','C2',13),('boundary','CB2',8),('cleanup','NQ',7),('cancellation','CU',8),('reactive','RC',8)]:
    args=['run','bin/probe.dart',name] if not count else ['run',f'bin/{name}.dart']
    log=dart(name,*args); records=[json.loads(l[len('O01_RESULT '):]) for l in log.splitlines() if l.startswith('O01_RESULT ')]
    require(len(records)==1, f'{name}: terminal count')
    rec=records[0]
    require(rec['status']=='completed' and rec['workspace']=='deleted' and not rec.get('deadlineExceeded') and rec['primary'] is None and rec['cleanup']==[] and rec['violations']==[],f'{name}: terminal contract')
    if count: require([l for l in rec['lines'] if re.fullmatch(r'PASS [A-Z0-9]+-\d+',l)]==expected_order[name],f'{name}: scenario order')
    else:
        marker={'sqlite':'D32-02/04/07/08 partial; missing-function negative control passed','drift':'D32-05/07 partial: Drift statement observed same-handle grant; reservation/exclusivity NOT demonstrated'}[name]
        require(rec['lines'].count(marker)==1,f'{name}: initial marker')
log=dart('adapter','run','bin/adapter_tests.dart');require(re.findall(r'^PASS EX4B-\d+$',log,re.M)==[f'PASS EX4B-{i:02}' for i in range(1,18)],'adapter markers')
stage('external-deadline',[sys.executable,'-c','import time; time.sleep(60)'],seconds=1,expect_timeout=True)
(out/'external-deadline-result.txt').write_text('PASS EX4B-18; synthetic process only; no native rollback claim')
for path,digest in manifest.items(): require(hashlib.sha256((root/path).read_bytes()).hexdigest()==digest,f'Input changed: {path}')
(out/'verification-complete.txt').write_text('All stages returned zero and structured checks passed; independent review required.')
