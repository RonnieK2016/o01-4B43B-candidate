"""Regression controls using the anchored, actual R1 evidence only in temporary read-only replay.
Mutations are in-memory copies; no hosted application/tool invocation.
"""
import argparse,copy,pathlib,tempfile,unittest,runpy,shlex,struct,zipfile,json
import packaging_b42_r1 as p
import packaging_b42_r2 as v
R=runpy.run_path(str(pathlib.Path(__file__).with_name('verify-4B42B-R2.py')))
OUTER=None
class TestActualEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='b42-r2-tests-')
        cls.root=pathlib.Path(cls.tmp.name)
        cls.identity=R['extract_anchored'](OUTER,cls.root)
        cls.e=cls.root/'evidence'
        cls.files,cls.rows,cls.entries,cls.log,cls.ids,cls.ws,cls.original=R['context'](cls.e)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.c=copy.deepcopy(self.original)
        self.lines=self.c['stdout'].splitlines()
        self.indices=[i for i,l in enumerate(self.lines) if 'Running: ' in l]
        self.comp=self.indices[:-1];self.link=self.indices[-1]
    def mutate(self,idx,fn):
        prefix,t=self.lines[idx].split('Running: ',1)
        a=shlex.split(t);a=fn(a)
        self.lines[idx]=prefix+'Running: '+shlex.join(a)
        self.c['stdout']='\n'.join(self.lines)
    def omit(self,i):
        del self.lines[i];self.c['stdout']='\n'.join(self.lines)
    def reject(self):
        with self.assertRaises((ValueError,KeyError)):v.verify_objective(self.c)
    def test_actual_eight_sources_and_objects(self):
        x=v.verify_objective(self.c)
        self.assertEqual(set(x['sources']),v.EXPECTED_SOURCES)
        self.assertEqual((x['source_count'],x['object_count'],x['link_input_count']),(8,8,8))
        self.assertTrue(x['intermediate_equals_final'])
    def test_original_failure_preserved(self):
        with self.assertRaisesRegex(ValueError,'Objective-C command inventory'):
            p.provenance(self.e/'build-records',self.ws,self.rows,self.log,'objective_c',self.ids)
    def test_missing_compile_command(self):self.omit(self.comp[3]);self.reject()
    def test_duplicate_compile_command(self):
        self.lines.insert(self.link,self.lines[self.comp[0]]);self.c['stdout']='\n'.join(self.lines);self.reject()
    def test_unexpected_source(self):
        self.mutate(self.comp[0],lambda a:[x.replace('dart_api_dl.c','unexpected.c') if x==a[a.index('-c')+1] else x for x in a]);self.reject()
    def test_same_count_duplicate_source(self):
        a=shlex.split(self.lines[self.comp[0]].split('Running: ',1)[1]);self.mutate(self.comp[1],lambda _:a);self.reject()
    def test_missing_object(self):
        del self.c['object_blobs'][next(iter(self.c['object_blobs']))];self.reject()
    def test_unexpected_object(self):
        path,b=next(iter(self.c['object_blobs'].items()));self.c['object_blobs'][path+'.o']=b;self.reject()
    def test_duplicate_output(self):
        a=shlex.split(self.lines[self.comp[0]].split('Running: ',1)[1]);obj=a[a.index('-o')+1]
        self.mutate(self.comp[1],lambda b:b[:-1]+[obj]);self.reject()
    def test_object_wrong_architecture(self):
        path,b=next(iter(self.c['object_blobs'].items()));x=bytearray(b);struct.pack_into('<I',x,4,0x1000007);self.c['object_blobs'][path]=bytes(x);self.reject()
    def test_object_wrong_platform(self):
        path,b=next(iter(self.c['object_blobs'].items()));x=bytearray(b);n=struct.unpack_from('<I',x,16)[0];pos=32
        for _ in range(n):
            cmd,size=struct.unpack_from('<II',x,pos)
            if cmd==0x32:struct.pack_into('<I',x,pos+8,2);break
            pos+=size
        self.c['object_blobs'][path]=bytes(x);self.reject()
    def test_object_wrong_type(self):
        path,b=next(iter(self.c['object_blobs'].items()));x=bytearray(b);struct.pack_into('<I',x,12,6);self.c['object_blobs'][path]=bytes(x);self.reject()
    def test_wrong_compiler(self):self.mutate(self.comp[0],lambda a:['/tmp/wrong-clang']+a[1:]);self.reject()
    def test_wrong_target(self):self.mutate(self.comp[0],lambda a:[x.replace('arm64-apple-ios-simulator','arm64-apple-ios') for x in a]);self.reject()
    def test_wrong_sdk(self):self.mutate(self.comp[0],lambda a:[x.replace('iPhoneSimulator26.5.sdk','iPhoneOS26.5.sdk') for x in a]);self.reject()
    def test_wrong_compile_flags(self):self.mutate(self.comp[0],lambda a:a+['-arch','x86_64']);self.reject()
    def test_missing_link(self):self.omit(self.link);self.reject()
    def test_duplicate_link(self):
        self.lines.append(self.lines[self.link]);self.c['stdout']='\n'.join(self.lines);self.reject()
    def test_missing_link_input(self):
        self.mutate(self.link,lambda a:[x for x in a if not x.endswith('/protocol.m.o')]);self.reject()
    def test_unexpected_link_input(self):
        self.mutate(self.link,lambda a:a[:-2]+['/tmp/unexpected.o']+a[-2:]);self.reject()
    def test_duplicate_link_input(self):
        self.mutate(self.link,lambda a:a[:-2]+[next(x for x in a if x.endswith('.o'))]+a[-2:]);self.reject()
    def test_wrong_link_output(self):self.mutate(self.link,lambda a:a[:-1]+['/tmp/unexpected.dylib']);self.reject()
    def test_wrong_link_flags(self):self.mutate(self.link,lambda a:a+['-arch','x86_64']);self.reject()
    def test_link_before_complete_compile(self):
        l=self.lines.pop(self.link);self.lines.insert(self.comp[0],l);self.c['stdout']='\n'.join(self.lines);self.reject()
    def test_missing_source_capture(self):
        del self.c['source_blobs'][next(iter(self.c['source_blobs']))];self.reject()
    def test_corrupt_source_capture(self):
        n=next(iter(self.c['source_blobs']));b=self.c['source_blobs'][n];self.c['source_blobs'][n]=bytes([b[0]^1])+b[1:];self.reject()
    def test_missing_source_dependency(self):
        self.c['out']['dependencies'].pop();self.reject()
    def test_wrong_compiler_hash(self):
        self.c['identities']['clang']['after']['sha256']='0'*64;self.reject()
    def test_signed_framework_resource_slot_corruption(self):
        f=dict(self.files);name='Frameworks/sqlite3.framework/_CodeSignature/CodeResources';f[name]=f[name]+b'bad'
        with self.assertRaisesRegex(ValueError,'special slot mismatch'):
            v.signing_replay(f,self.rows,p.readj(self.e/'signatures.json'))
    def test_runner_strict_failure_not_waived(self):
        s=v.signing_replay(self.files,self.rows,p.readj(self.e/'signatures.json'))
        self.assertEqual(s['strict_pass'],10)
        self.assertEqual(s['strict_nonzero'],['.','Runner'])
        self.assertFalse(s['full_application_resource_seal_verified'])
        self.assertTrue(s['scopes']['Runner'].startswith('REVIEW_REQUIRED'))
    def test_unexpected_signing_failure(self):
        s=p.readj(self.e/'signatures.json');s['Runner']['verify']['stderr']='unrelated signature failure'
        with self.assertRaises(ValueError):v.signing_replay(self.files,self.rows,s)
    def test_invalid_evidence_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'not-evidence.zip';path.write_bytes(b'not original')
            with self.assertRaisesRegex(ValueError,'not approved immutable'):R['extract_anchored'](path,pathlib.Path(d))
    def test_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            f=pathlib.Path(d)/'bad.zip'
            with zipfile.ZipFile(f,'w') as z:
                z.writestr('one',b'bad');z.writestr('archive-manifest.json',json.dumps({'one':p.sha(b'good')}))
            with zipfile.ZipFile(f) as z:
                with self.assertRaisesRegex(ValueError,'fingerprint mismatch'):R['manifest_archive'](z)
    def test_unsafe_archive_path(self):
        with tempfile.TemporaryDirectory() as d:
            f=pathlib.Path(d)/'bad.zip'
            with zipfile.ZipFile(f,'w') as z:z.writestr('../escaped',b'x')
            with zipfile.ZipFile(f) as z:
                with self.assertRaisesRegex(ValueError,'unsafe ZIP entry'):R['safe_names'](z)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--evidence',type=pathlib.Path,required=True);args=ap.parse_args();OUTER=args.evidence
    unittest.main(argv=[__file__],verbosity=2)
