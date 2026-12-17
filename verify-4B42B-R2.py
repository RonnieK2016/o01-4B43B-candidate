"""Read-only offline replay of the exact approved hosted R1 evidence.
No Flutter, Xcode, Git, codesign, compiler, installation, or mobile runtime invocation.
"""
import argparse, json, pathlib, tempfile, zipfile, hashlib, stat, runpy, traceback, sys, collections, re, shutil
import packaging_b42_r1 as p
import packaging_b42_r2 as v
ROOT=pathlib.Path(__file__).resolve().parent
R1_SHA='da84db6c57627b50d7ff59ab8fc9912b2693ba4cd45677624be5eb62186957f6'
OUTER_SHA='6d91449e16983227ecdd6db635283d5bba66aa22f322f973bc842709ef489961'
INNER_SHA='82f1896afd88859e54fda4e897a0091c1094ac8daffa4b072690fb46632091a6'
PREFLIGHT_SHA='25f96a401c61b5c8d42855a0a2dce342fd78544b22d9355e8026a472867f4d19'
require=p.require

def canon(x):return (json.dumps(x,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode()
def fp(b):return dict(sha256=p.sha(b),size=len(b),crlf=b.count(b'\r\n'),lf=b.count(b'\n'),lf_sha256=p.sha(b.replace(b'\r\n',b'\n')))
def safe_names(z):
    names=z.namelist()
    require(len(names)==len(set(n.casefold() for n in names)),'duplicate ZIP path')
    for i in z.infolist():
        name=i.filename;q=pathlib.PurePosixPath(name)
        require(name and not q.is_absolute() and '..' not in q.parts and '\\' not in name
                and ':' not in name and not i.is_dir() and not stat.S_ISLNK(i.external_attr>>16)
                and q.as_posix()==name,'unsafe ZIP entry '+name)
    return names
def manifest_archive(z):
    names=safe_names(z);m=json.loads(z.read('archive-manifest.json'))
    require(set(names)==set(m)|{'archive-manifest.json'} and 'archive-manifest.json' not in m and z.testzip() is None,'archive membership/CRC')
    require(all(p.sha(z.read(n))==h for n,h in m.items()),'archive manifest fingerprint mismatch')
    return m
def extract_anchored(outer,destination):
    require(p.digest(outer)==OUTER_SHA,'not approved immutable R1 outer evidence')
    with zipfile.ZipFile(outer) as z:
        names=safe_names(z);require(z.testzip() is None and len(names)==4,'outer archive membership')
        entries={pathlib.PurePosixPath(n).name:n for n in names}
        require(set(entries)=={'o01-4B42B-R1-evidence.zip','o01-4B42B-R1-preflight.zip','4B42B-R1-regression.txt','4B42B-R1-setup.txt'},'outer payload names')
        incoming={}
        for name,h,dirn in [('o01-4B42B-R1-evidence.zip',INNER_SHA,'evidence'),('o01-4B42B-R1-preflight.zip',PREFLIGHT_SHA,'preflight')]:
            data=z.read(entries[name]);require(p.sha(data)==h,'anchored inner archive hash '+name)
            file=destination/name;file.write_bytes(data)
            with zipfile.ZipFile(file) as inner:
                m=manifest_archive(inner);target=destination/dirn;target.mkdir();inner.extractall(target)
                incoming[dirn]=dict(entries=len(m)+1,manifest_fingerprints=len(m),sha256=h)
        transcripts={n:z.read(entries[n]) for n in ('4B42B-R1-regression.txt','4B42B-R1-setup.txt')}
        require((destination/'evidence/runner-regression.txt').read_bytes()==transcripts['4B42B-R1-regression.txt']==(destination/'preflight/runner-regression.txt').read_bytes(),'regression transcript continuity')
        incoming['outer']=dict(entries=4,sha256=OUTER_SHA)
        incoming['transcripts']={n:p.sha(b) for n,b in transcripts.items()}
        return incoming

def verify_candidate(r1zip,root):
    require(p.digest(r1zip)==R1_SHA,'not delivered R1 candidate ZIP')
    with zipfile.ZipFile(r1zip) as z:
        names=safe_names(z);require(len(names)==219 and z.testzip() is None,'R1 candidate ZIP')
        m=json.loads(z.read('manifest-4B42B-R1.json'));require(set(names)==set(m)|{'manifest-4B42B-R1.json'},'R1 candidate manifest membership')
        for n,data in m.items():require(fp(z.read(n))==data,'R1 candidate fingerprint '+n)
        for n in names:
            require((root/n).is_file() and (root/n).read_bytes()==z.read(n),'R1 entry not preserved '+n)
        m2=p.readj(root/'manifest-4B42B-R2.json')
        require(set(names)<=set(m2) and all(m2[n]==fp(z.read(n)) for n in names),'R2 manifest R1 coverage')
        for n,d in m2.items():
            q=pathlib.PurePosixPath(n);require(not q.is_absolute() and '..' not in q.parts and (root/n).is_file() and fp((root/n).read_bytes())==d,'R2 candidate fingerprint '+n)
        return dict(r1_candidate_entries=len(names),r1_manifest_fingerprints=len(m),r2_manifest_fingerprints=len(m2),r1_sha256=R1_SHA),m

def read_bundle(e):
    with zipfile.ZipFile(e/'simulator-app.zip') as z:
        require(z.testzip() is None,'bundle CRC')
        files={n.removeprefix('Runner.app/'):z.read(n) for n in z.namelist() if not n.endswith('/')}
        entries=len(z.namelist())
    p.bundle_zip(e/'simulator-app.zip','Runner.app',p.readj(e/'bundle-inventory.json'))
    rows={n:p.parse(b) for n,b in files.items() if b[:4] in p.MAGICS}
    p.inventory(rows)
    reported=p.readj(e/'macho.json')
    require(set(rows)==set(reported) and all(rows[n]==reported[n]['parsed'] for n in rows),'Mach-O parsed record mismatch')
    return files,rows,entries

def context(e):
    files,rows,entries=read_bundle(e)
    log=(e/'simulator-build.stdout').read_text()
    ids=p.readj(e/'native-tool-identities.json')
    require(len(ids)==10 and all(t['before']==t['after'] and re.fullmatch('[0-9a-f]{64}',t['before']['sha256']) for t in ids.values()),'tool fingerprint continuity')
    ip=next((e/'build-records/app/.dart_tool/hooks_runner/objective_c').glob('*/input.json'))
    _,rawpath=p.hook_data(p.readj(ip),p.readj(ip.with_name('output.json')),'objective_c')
    ws=rawpath.split('/app/.dart_tool/')[0]
    return files,rows,entries,log,ids,ws,v.load_objective(e,ws,rows,log,ids)

def verify_transport(e,preflight,m,root):
    heads=set();counts={}
    for label,d in [('preflight',preflight),('compilation',e)]:
        for stage in ('before','after'):
            j=p.readj(d/('integrity-'+stage+'.json'));items=j['rows']
            require(len(items)==len(m) and set(x['path'] for x in items)==set(m) and not j['extra_tracked'] and not j['missing_tracked'] and j['manifest_blob_equal'],'Git membership')
            require(all(not x['errors'] and x['expected']==m[x['path']]==x['checkout']==x['blob'] and x['attributes']=={k:'unset' for k in ('text','filter','working-tree-encoding','ident')} for x in items),'Git fingerprint/attribute mismatch')
            heads.add(j['head']);counts[label+'-'+stage]=len(items)
    require(len(heads)==1,'Git commit mismatch')
    sources=p.readj(e/'source-manifest.json');require(sources==p.readj(root/'references/4B42A-R3-reviewed-source.json') and all(p.digest(e/'flutter-source'/n)==h for n,h in sources.items()),'Flutter source identity')
    w=p.readj(e/'workspace-integrity.json')
    require(not w['changed'] and w['before']==w['after'] and all(p.digest(root/n)==h for n,h in w['before'].items()) and 'UNCLASSIFIED' not in w['generated'].values(),'protected workspace/generated classification')
    return dict(git=counts,commit=next(iter(heads)),flutter_source=len(sources),protected_files=len(w['before']),generated_paths=len(w['generated']))

def replay(root,outer,r1zip):
    before={'outer':p.digest(outer),'candidate':p.digest(r1zip)}
    candidate,m=verify_candidate(r1zip,root)
    with tempfile.TemporaryDirectory(prefix='b42-r2-readonly-') as t:
        d=pathlib.Path(t);archives=extract_anchored(outer,d);e=d/'evidence'
        transport=verify_transport(e,d/'preflight',m,root)
        records=p.readj(e/'build-record-inventory.json')
        require(not records['errors'] and set(records['files'])=={f.relative_to(e/'build-records').as_posix() for f in (e/'build-records').rglob('*') if f.is_file()} and all(p.digest(e/'build-records'/n)==x['sha256'] and (e/'build-records'/n).stat().st_size==x['size'] for n,x in records['files'].items()),'build record inventory or fingerprints')
        scope=p.readj(e/'scope.json');require(scope==dict(configuration_only_experiment='WITHDRAWN; execution prohibited',device_build=False,installation=False,runtime=False,scaffold_amendment=False,simulator_debug_build_authorized=True),'R1 scope mismatch')
        commands=p.readj(e/'commands.json');require(len(commands)==89 and commands['simulator-build']['returncode']==0 and {k for k,x in commands.items() if x['returncode']!=0}=={'sign-0-verify','sign-5-verify'},'unexpected R1 command outcome')
        require(p.readj(e/'build-contract.json')==dict(argv=['flutter','build','ios','--simulator','--debug','--no-pub','--verbose'],overrides=p.OVERRIDES),'build contract')
        require(p.readj(e/'errors.json')==[],'R1 execution errors')
        files,rows,entries,log,ids,ws,ctx=context(e)
        r1_checks=p.readj(e/'acceptance-checks.json')
        require(len(r1_checks)==28 and {k for k,x in r1_checks.items() if x['status']!='PASS'}=={'provenance-objective_c'} and 'Objective-C command inventory' in r1_checks['provenance-objective_c']['traceback'],'original failure baseline')
        try:p.provenance(e/'build-records',ws,rows,log,'objective_c',ids)
        except ValueError as ex:require(str(ex)=='Objective-C command inventory','unexpected original verifier error')
        else:raise ValueError('original verifier failure not reproduced')
        objc=v.verify_objective(ctx)
        sqlite=p.provenance(e/'build-records',ws,rows,log,'sqlite3',ids)
        require(sqlite['intermediate_equals_final'],'SQLite intermediate mismatch')
        # Re-evaluate source configuration, asset mapping, propagation, dependency graph and signing using preserved bytes.
        helpers=runpy.run_path(str(root/'compile-4B42B-R1.py'))
        propagation=helpers['propagation'](log)
        graph=helpers['package_graph']((root/'app/pubspec.lock').read_text(),p.readj(e/'package_config.json'))
        require(v.LOCKED_OBJECTIVE_C_SHA in (root/'app/pubspec.lock').read_text(),'approved Objective-C lock hash missing')
        p.asset_manifest(json.loads(files['Frameworks/App.framework/flutter_assets/NativeAssetsManifest.json']))
        deps=p.resolve_loads(rows)
        signing=v.signing_replay(files,rows,p.readj(e/'signatures.json'))
        result=dict(scope='offline verification, no new hosted execution, no installation/runtime, no phase closure',
          approved_R1_archive_identity=archives,candidate=candidate,transport=transport,
          build_records=len(records['files']),R1_recorded_commands=len(commands),R1_recorded_success=sum(x['returncode']==0 for x in commands.values()),
          original_automated_result='unchanged: 27 PASS (two signing REVIEW_REQUIRED), one Objective-C command inventory FAIL',
          reproduced_original_failure=True,corrected_objective_c_result='PASS',objective_c=objc,sqlite3=sqlite,
          bundle=dict(entries=entries,files=len(files),mach_o=rows,dependency_records=deps),
          architecture_propagation=propagation,package_graph=graph,signing=signing,
          B42={f'B42-{i:02}':('PASS_BOUNDED_SIGNING_CLASSIFICATION_GA32NP' if i==6 else 'PASS_PENDING_R2_REGRESSION_TRANSCRIPT' if i==7 else 'PASS') for i in range(1,9)},
          RB42={f'RB42-{i:02}':('PASS_BOUNDED_SIGNING_CLASSIFICATION_GA32NP' if i==9 else 'PASS_PENDING_R2_FINAL_CONTROLS_AND_ARCHIVE' if i in (11,12,14) else 'PASS') for i in range(1,15)},
          closure=False)
    require(before=={'outer':p.digest(outer),'candidate':p.digest(r1zip)},'original archive changed during replay')
    result['inputs_unchanged']=before;return result

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--evidence',type=pathlib.Path,required=True);ap.add_argument('--r1-candidate',type=pathlib.Path,required=True);ap.add_argument('--report',type=pathlib.Path,required=True);a=ap.parse_args()
    require(not a.report.exists() and a.report.resolve() not in (a.evidence.resolve(),a.r1_candidate.resolve()),'report must be a new separate file')
    try:
        res=replay(ROOT,a.evidence,a.r1_candidate);status=0
    except Exception:
        res=dict(scope='offline verification',result='FAIL',traceback=traceback.format_exc(),closure=False);status=1
    a.report.parent.mkdir(parents=True,exist_ok=True)
    with a.report.open('xb') as f:f.write(canon(res))
    if status:print(res['traceback'],file=sys.stderr)
    else:
        print('PASS: R1 evidence identity, candidate preservation, 7 Mach-O, raw/intermediate/final provenance')
        print('Objective-C:',res['objective_c']['source_count'],'sources,',res['objective_c']['object_count'],'objects,',res['objective_c']['link_input_count'],'link inputs')
        print('Signing: strict successes',res['signing']['strict_pass'],'retained nonzero',res['signing']['strict_nonzero'])
        print('Original R1 failure reproduced, corrected verification PASS, no hosted commands executed.')
    print('Report:',a.report)
    return status
if __name__=='__main__':sys.exit(main())
