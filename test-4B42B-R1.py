"""Synthetic local controls. No Xcode/Flutter/mobile compilation."""
import copy,hashlib,json,os,pathlib,runpy,struct,tempfile,unittest,zipfile
from unittest.mock import patch
import packaging_b42_r1 as p
R=runpy.run_path(str(pathlib.Path(__file__).with_name('compile-4B42B-R1.py')))
def binary(name=None,cpu=p.CPU,platform=7,minos=15<<16,flags=2,typ=6,payload=b'abcd'):
    # Thin ARM64 synthetic Mach-O, 4096-byte code limit, one file-backed section.
    commands=[]
    def stringcmd(c,s):
        data=s.encode()+b'\0';size=(24+len(data)+7)//8*8
        return struct.pack('<6I',c,size,24,0,0,0)+data+b'\0'*(size-24-len(data))
    seg=struct.pack('<II16s4Q4I',0x19,152,b'__TEXT',0,4096,0,4096,7,5,1,0)
    sec=struct.pack('<16s16s2Q8I',b'__text',b'__TEXT',1024,len(payload),1024,2,0,0,0,0,0,0)
    commands.extend([seg+sec,struct.pack('<II16s',0x1b,24,b'U'*16),struct.pack('<6I',0x32,24,platform,minos,26<<16,0)])
    if name:commands.append(stringcmd(0xd,name))
    cdlen=80;sigsize=20+cdlen;commands.append(struct.pack('<4I',0x1d,16,4096,sigsize))
    cmds=b''.join(commands);head=struct.pack('<8I',0xfeedfacf,cpu,0,typ,len(commands),len(cmds),0,0)
    blob=(head+cmds).ljust(1024,b'\0')+payload;blob=blob.ljust(4096,b'\0')
    cd=struct.pack('>9I4B',0xfade0c02,cdlen,0x20000,flags,48,40,0,1,4096,32,2,0,12)+b'id\0\0\0\0\0\0'+hashlib.sha256(blob).digest()
    return blob+struct.pack('>5I',0xfade0cc0,sigsize,1,0,20)+cd
def rows():
    d={'Runner':p.parse(binary(typ=2,flags=0x20002)),'Runner.debug.dylib':p.parse(binary('@rpath/Runner.debug.dylib',flags=0x20002))}
    d.update({n:p.parse(binary('@rpath/'+n.removeprefix('Frameworks/'))) for n in p.FRAMEWORKS.values()})
    return d
def j(path,value):path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value))
class Tests(unittest.TestCase):
    def setUp(self):self.rows=rows()
    def reject(self,fn,*args):self.assertRaises((ValueError,KeyError,struct.error),fn,*args)
    def test_inventory_positive(self):p.inventory(self.rows);self.rows['__preview.dylib']=self.rows['Runner.debug.dylib'];p.inventory(self.rows)
    def test_missing_objc(self):del self.rows[p.FRAMEWORKS['objective_c']];self.reject(p.inventory,self.rows)
    def test_missing_runner(self):del self.rows['Runner'];self.reject(p.inventory,self.rows)
    def test_unknown(self):self.rows['foreign']=self.rows['Runner'];self.reject(p.inventory,self.rows)
    def test_device(self):self.reject(p.parse,binary(platform=2))
    def test_x64(self):self.reject(p.parse,binary(cpu=0x1000007))
    def test_deployment(self):self.reject(p.parse,binary(minos=16<<16))
    def test_fat(self):
        b=binary();good=struct.pack('>7I',0xcafebabe,1,p.CPU,0,32,len(b),5).ljust(32,b'\0')+b
        self.assertEqual(p.parse(good)['fat']['slices'],1)
        self.reject(p.parse,struct.pack('>II',0xcafebabe,2)+good[8:])
    def test_corrupt_code_page(self):
        b=bytearray(binary());b[1024]^=1;self.assertFalse(p.valid_pages(p.parse(bytes(b))))
    def test_bad_uuid_or_section(self):
        a=p.parse(binary());b=p.parse(binary(payload=b'evil'));self.reject(p.same_code,a,b,'test')
        b=copy.deepcopy(a);b['uuid']='other';self.reject(p.same_code,a,b,'test')
    def test_manifest_positive(self):
        p.asset_manifest({'format-version':[1,0,0],'native-assets':{'ios_arm64':{a:['absolute',f'@rpath/{n}.framework/{n}'] for n,a in p.ASSETS.items()}}})
    def test_wrong_asset_path(self):
        d={'format-version':[1,0,0],'native-assets':{'ios_arm64':{a:['absolute',f'@rpath/{n}.framework/{n}'] for n,a in p.ASSETS.items()}}}
        d['native-assets']['ios_arm64'][p.ASSET]=['absolute','@rpath/wrong'];self.reject(p.asset_manifest,d)
    def test_wrong_asset_id(self):self.reject(p.asset_manifest,{'format-version':[1,0,0],'native-assets':{'ios_arm64':{'wrong':['absolute','@rpath/sqlite3.framework/sqlite3']}}})
    def test_ambient_env(self):self.reject(p.environment,{'FLUTTER_XCODE_ARCHS':'x86_64'});self.assertEqual(p.environment({}),p.OVERRIDES)
    def test_unresolved_dependency(self):
        self.rows['Runner']['dependencies']=[{'name':'@rpath/nonexistent','cmd':12}];self.reject(p.resolve_loads,self.rows)
    def test_resolved_dependency(self):
        self.rows['Runner']['rpaths']=['@executable_path'];self.rows['Runner']['dependencies']=[{'name':'@rpath/Runner.debug.dylib','cmd':12}]
        self.assertEqual(p.resolve_loads(self.rows)[0]['resolved'],'Runner.debug.dylib')
    def signature(self,n,rc=0,reason='',identity='adhoc'):
        det=dict(returncode=0,stdout='Signature='+identity+'\nTeamIdentifier=not set\n'+('linker-signed\nSealed Resources=none' if n in ('Runner','.') else ''),stderr='')
        return p.signature_result(n,det,dict(returncode=rc,stdout='',stderr=reason),self.rows,False)
    def test_strict_framework(self):self.assertEqual(self.signature(p.FRAMEWORKS['objective_c']),'PASS_STRICT_ADHOC')
    def test_failed_framework(self):self.reject(self.signature,p.FRAMEWORKS['sqlite3'],1,'code has no resources but signature indicates they must be present')
    def test_known_runner_review(self):self.assertTrue(self.signature('Runner',1,'code has no resources but signature indicates they must be present').startswith('REVIEW_REQUIRED'))
    def test_unknown_runner_failure(self):self.reject(self.signature,'Runner',1,'invalid signature')
    def test_distribution_signature(self):self.reject(self.signature,'Runner',0,'','distribution')
    def test_unsigned_app_scope(self):
        d=dict(returncode=1,stdout='',stderr='code object is not signed at all')
        self.assertEqual(p.signature_result('.',d,d,self.rows,False),'REVIEW_REQUIRED_UNSIGNED_APPLICATION_BUNDLE')
        self.reject(p.signature_result,'.',d,d,self.rows,True)
    def test_missing_intermediate_collection(self):
        with tempfile.TemporaryDirectory() as d:
            w=pathlib.Path(d)/'w';e=pathlib.Path(d)/'e';f=w/'app/build/ios/Debug-iphonesimulator/native_assets/sqlite3.framework/sqlite3';f.parent.mkdir(parents=True);f.write_bytes(binary())
            g=w/'app/.dart_tool/hooks_runner/shared/objective_c/build/abc/obj/a.o';g.parent.mkdir(parents=True);g.write_bytes(b'obj')
            res=R['copy_records'](w,e);self.assertFalse(res['errors']);self.assertEqual(len(res['files']),2);self.assertEqual((e/'build-records'/f.relative_to(w)).read_bytes(),f.read_bytes())
    def test_archive_checks(self):
        with tempfile.TemporaryDirectory() as d:
            q=pathlib.Path(d);e=q/'e';e.mkdir();(e/'a').write_bytes(b'a');z=q/'a.zip'
            R['archive'](e,z);R['validate_archive'](z)
            with zipfile.ZipFile(z,'a') as f:f.writestr('unlisted',b'x')
            self.reject(R['validate_archive'],z)
    def test_bundle_archive(self):
        with tempfile.TemporaryDirectory() as d:
            z=pathlib.Path(d)/'b.zip'
            with zipfile.ZipFile(z,'w') as f:f.writestr('Runner.app/Runner',b'abc')
            p.bundle_zip(z,'Runner.app',{'Runner':{'size':3,'sha256':p.sha(b'abc')}})
            self.reject(p.bundle_zip,z,'Runner.app',{'Runner':{'size':3,'sha256':'bad'}})
    def test_checks_continue_after_failure(self):
        with tempfile.TemporaryDirectory() as d:
            q=pathlib.Path(d);r=R['Runner'](q,q,q)
            r.check('bad',lambda:p.require(False,'test'));r.check('good',lambda:42)
            self.assertEqual(r.checks['bad']['status'],'FAIL');self.assertEqual(r.checks['good']['result'],42)
    def test_sqlite_full_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            rec=pathlib.Path(d);ws='/workspace';pkg='sqlite3';ip=rec/'app/.dart_tool/hooks_runner/sqlite3/abc/input.json'
            rawrel='app/.dart_tool/hooks_runner/shared/sqlite3/build/download/libsqlite3.dylib'
            midrel='app/build/ios/Debug-iphonesimulator/native_assets/sqlite3.framework/sqlite3'
            raw=binary('@rpath/libsqlite3.dylib');mid=binary('@rpath/sqlite3.framework/sqlite3')
            for rel,data in [(rawrel,raw),(midrel,mid)]:
                f=rec/rel;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(data)
            tools={n:dict(selected='/tool/'+n,before={'sha256':n},after={'sha256':n}) for n in ('clang','ld','ar')}
            cfg=dict(target_os='ios',target_architecture='arm64',ios=dict(target_sdk='iphonesimulator',target_version=15),link_mode_preference='dynamic',c_compiler=dict(cc='/tool/clang',ld='/tool/ld',ar='/tool/ar'))
            inp=dict(package_name=pkg,package_root='/cache/sqlite3-3.6.0',out_file=ws+'/'+ip.with_name('output.json').relative_to(rec).as_posix(),config=dict(extensions=dict(code_assets=cfg),build_asset_types=['code_assets/code'],linking_enabled=False),user_defines=dict(workspace_pubspec=dict(defines=dict(source='sqlite3'))))
            out=dict(status='success',assets=[dict(type='code_assets/code',encoding=dict(id=p.ASSET,file=ws+'/'+rawrel,link_mode=dict(type='dynamic_loading_bundle')))])
            j(ip,inp);j(ip.with_name('output.json'),out)
            rr=ws+'/'+rawrel;mm=ws+'/'+midrel
            log='Running build hooks for ios_arm64 '+ws+'/'+ip.relative_to(rec).as_posix()+'\nexecuting: xcrun lipo -create '+rr+' '+mm+'\nexecuting: xcrun install_name_tool -id @rpath/sqlite3.framework/sqlite3 '+mm+'\nexecuting: xcrun codesign --force --sign - --timestamp=none '+str(pathlib.PurePosixPath(mm).parent)+'\nCopying native assets sqlite3 from '+str(pathlib.PurePosixPath(mm).parent.parent)
            with patch.object(p,'RAW',p.sha(raw)):
                result=p.provenance(rec,ws,self.rows,log,pkg,tools);self.assertTrue(result['intermediate_equals_final'])
                # Independent missing-stage and malformed provenance rejection.
                (rec/midrel).unlink();self.reject(p.provenance,rec,ws,self.rows,log,pkg,tools)
                (rec/midrel).write_bytes(mid);self.reject(p.provenance,rec,ws,self.rows,log.replace('codesign','other'),pkg,tools)
                cfg['ios']['target_sdk']='iphoneos';j(ip,inp);self.reject(p.provenance,rec,ws,self.rows,log,pkg,tools)
                cfg['ios']['target_sdk']='iphonesimulator';j(ip,inp)
            self.reject(p.provenance,rec,ws,self.rows,log,pkg,tools) # real raw checksum must reject synthetic
    def test_objective_dependency_inventory(self):
        out={'dependencies':['src/a.m'],'assets':[{'encoding':{'file':'raw.dylib'}}]}
        rec={'file_system':[{'path':'src/a.m','size':12},{'path':'raw.dylib','size':42}]}
        self.assertEqual(p.objective_dependency_inventory(out,rec),{'src/a.m':12})
        rec['file_system'].append({'path':'unexpected','size':1});self.reject(p.objective_dependency_inventory,out,rec)
    def test_objective_c_full_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            rec=pathlib.Path(d);ws='/workspace';pkg='objective_c';ip=rec/'app/.dart_tool/hooks_runner/objective_c/abc/input.json'
            rawrel='app/.dart_tool/hooks_runner/shared/objective_c/build/abc/objective_c.dylib';midrel='app/build/ios/Debug-iphonesimulator/native_assets/objective_c.framework/objective_c'
            raw=binary('/original/objective_c.dylib');mid=binary('@rpath/objective_c.framework/objective_c')
            for rel,data in [(rawrel,raw),(midrel,mid)]:
                f=rec/rel;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(data)
            tools={n:dict(selected='/tool/'+n,before={'sha256':n},after={'sha256':n}) for n in ('clang','ld','ar')}
            cfg=dict(target_os='ios',target_architecture='arm64',ios=dict(target_sdk='iphonesimulator',target_version=15),link_mode_preference='dynamic',c_compiler=dict(cc='/tool/clang',ld='/tool/ld',ar='/tool/ar'))
            inp=dict(package_name=pkg,package_root='/cache/objective_c-9.6.4',out_file=ws+'/'+ip.with_name('output.json').relative_to(rec).as_posix(),config=dict(extensions=dict(code_assets=cfg),build_asset_types=['code_assets/code'],linking_enabled=False))
            out=dict(status='success',assets=[dict(type='code_assets/code',encoding=dict(id=p.ASSETS[pkg],file=ws+'/'+rawrel,link_mode=dict(type='dynamic_loading_bundle')))])
            j(ip,inp);j(ip.with_name('output.json'),out)
            rr=ws+'/'+rawrel;mm=ws+'/'+midrel
            log='Running build hooks for ios_arm64 '+ws+'/'+ip.relative_to(rec).as_posix()+'\nexecuting: xcrun lipo -create '+rr+' '+mm+'\nexecuting: xcrun install_name_tool -id @rpath/objective_c.framework/objective_c '+mm+'\nexecuting: xcrun codesign --force --sign - --timestamp=none '+str(pathlib.PurePosixPath(mm).parent)+'\nCopying native assets objective_c from '+str(pathlib.PurePosixPath(mm).parent.parent)
            cmd='/tool/clang -target arm64-apple-ios-simulator -isysroot /SDK/iPhoneSimulator26.5.sdk -mios-version-min=15 '
            objects=[];lines=[]
            for i in range(7):
                f=rec/f'app/.dart_tool/hooks_runner/shared/objective_c/build/abc/obj/{i}.o';f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(bytes([i]))
                path=ws+'/'+f.relative_to(rec).as_posix();objects.append(path);lines.append('Running: '+cmd+'-c src/'+str(i)+'.m -o '+path)
            lines.append('Running: '+cmd+'-shared '+' '.join(objects)+' -o '+rr)
            stdout=ip.parent/'stdout.txt';stdout.write_text('\n'.join(lines))
            res=p.provenance(rec,ws,self.rows,log,pkg,tools);self.assertEqual(len(res['objects']),7)
            stdout.write_text('\n'.join(lines).replace('arm64-apple-ios-simulator','x86_64-apple-ios-simulator'));self.reject(p.provenance,rec,ws,self.rows,log,pkg,tools)
            stdout.write_text('\n'.join(lines));tools['clang']['after']['sha256']='other';self.reject(p.provenance,rec,ws,self.rows,log,pkg,tools)

if __name__=='__main__':unittest.main(verbosity=2)
