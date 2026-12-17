"""Offline replay of R0 *extracted authoritative inner* evidence, no build or native tools."""
import pathlib,sys,zipfile,json,runpy
import packaging_b42_r1 as p
r=runpy.run_path(str(pathlib.Path(__file__).with_name('compile-4B42B-R1.py')))
E=pathlib.Path(sys.argv[1]);records=E/'build-records';log=(E/'simulator-build.txt').read_text()
m=p.readj(E/'archive-manifest.json');p.require(set(r['snapshot'](E))==set(m)|{'archive-manifest.json'} and all(p.digest(E/n)==h for n,h in m.items()),'R0 evidence fingerprints')
with zipfile.ZipFile(E/'simulator-app.zip') as z:
    rows={}
    files={}
    for n in z.namelist():
        if n.endswith('/'):continue
        b=z.read(n);name=n.removeprefix('Runner.app/');files[name]=dict(size=len(b),sha256=p.sha(b))
        if b[:4] in p.MAGICS:rows[name]=p.parse(b)
    p.inventory(rows);deps=p.resolve_loads(rows);p.asset_manifest(json.loads(z.read('Runner.app/Frameworks/App.framework/flutter_assets/NativeAssetsManifest.json')))
p.bundle_zip(E/'simulator-app.zip','Runner.app',files)
print('R0 archive manifest verified:',len(m))
print('R0 bundle verified:',len(files),'files,',len(rows),'Mach-O,',sum(x['matched'] for y in rows.values() for x in y['signature']),'matching code pages,',len(deps),'dependency records')
r['propagation'](log);print('R0 actual architecture propagation PASS')
r['package_graph']((pathlib.Path(__file__).parent/'app/pubspec.lock').read_text(),p.readj(E/'package_config.json'));print('R0 package graph PASS')
for pkg in p.ASSETS:
    ip=next((records/'app/.dart_tool/hooks_runner'/pkg).glob('*/input.json'));inp=p.readj(ip);cfg,rawpath=p.hook_data(inp,p.readj(ip.with_name('output.json')),pkg)
    if pkg=='objective_c':print('R0 Objective-C source dependency paths:',len(p.objective_dependency_inventory(p.readj(ip.with_name('output.json')),p.readj(ip.with_name('dependencies.dependencies_hash_file.json')))))
    ws=rawpath.split('/app/.dart_tool/')[0];raw=p.parse(p.within_record(rawpath,ws,records).read_bytes())
    p.same_code(raw,rows[p.FRAMEWORKS[pkg]],pkg)
    if pkg=='sqlite3':p.require(raw['sha256']==p.RAW,'raw identity')
    print(pkg,'raw-to-final section continuity',len(raw['sections']))
    tools={n:dict(selected=cfg['c_compiler'][k],before={},after={}) for k,n in [('cc','clang'),('ld','ld'),('ar','ar')]}
    try:p.provenance(records,ws,rows,log,pkg,tools)
    except ValueError as ex:
        p.require('missing extensionless intermediate' in str(ex),'unexpected replay failure '+str(ex));print(pkg,'missing intermediate correctly rejected')
    else:raise AssertionError('R0 missing intermediate accepted')
for i,n in enumerate(sorted(rows)):
    detail=(E/f'binary-{i}-signature.txt').read_text();verify=(E/f'binary-{i}-verify.txt').read_text()
    result=p.signature_result(n,dict(returncode=0,stdout=detail,stderr=''),dict(returncode=1 if n=='Runner' else 0,stdout=verify,stderr=''),rows,False)
    print(n,result)
print('PASS: prior evidence replay; no new hosted compilation or signature verification')
