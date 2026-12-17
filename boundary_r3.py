"""Exact direct-command contract, not descendant containment."""
import pathlib, subprocess, sys, tempfile, json
SETTINGS = ('-workspace','Runner.xcworkspace','-scheme','Runner','-configuration','Debug','-sdk','iphonesimulator','-destination','generic/platform=iOS Simulator','-showBuildSettings','ARCHS=arm64','ONLY_ACTIVE_ARCH=NO','CODE_SIGNING_ALLOWED=NO')
ALLOWED = {SETTINGS, ('-version',), ('-showsdks',), ('-resolvePackageDependencies', '-workspace','Runner.xcworkspace','-scheme','Runner')}
def require_settings(args):
    if tuple(args) not in ALLOWED: raise PermissionError('Unreviewed exact argv')
def dispatch(args, executor):
    require_settings(args)
    return executor(tuple(args))
def preconditions(w):
    ios=w/'app'/'ios'; project=ios/'Runner.xcodeproj'/'project.pbxproj'
    checks={'spm_project_reference':'XCLocalSwiftPackageReference' in project.read_text() and 'FlutterGeneratedPluginSwiftPackage' in project.read_text(),'no_podfile':not any(p.name=='Podfile' for p in ios.rglob('*')),'no_build_products':not any(p.suffix in ('.app','.o','.dylib','.a') for p in w.rglob('*'))}
    if not all(checks.values()): raise RuntimeError(str(checks))
    return checks
def controls():
    calls=[]; results=[]
    for args, expected in [(SETTINGS,True),(('-version',),True),(('build',),False),(('archive',),False),(SETTINGS+('build',),False),(('-workspace','Runner.xcworkspace'),False),(('-resolvePackageDependencies','build'),False),(('clean',),False),(('test',),False),(('-showBuildSettings','ACTION=build'),False)]:
        count=len(calls)
        try: dispatch(args,lambda a:calls.append(a)); accepted=True
        except PermissionError: accepted=False
        assert accepted==expected and len(calls)-count==int(expected)
        results.append({'argv':args,'accepted':accepted,'expected':expected})
    # Harmless absolute executable demonstrates that direct broker is not a descendant sandbox.
    with tempfile.TemporaryDirectory() as d:
        marker=pathlib.Path(d)/'marker'
        subprocess.run([sys.executable,'-c','import pathlib,sys; pathlib.Path(sys.argv[1]).touch()',str(marker)],check=True)
        assert marker.exists()
    return {'controls':results,'absolute_path_outside_broker_executed':True,'descendant_containment':False,'experiment_authorized':False}
if __name__=='__main__': print(json.dumps(controls(),indent=2))
