import unittest,tempfile,pathlib,importlib.util,hashlib,json,traceback,zipfile
spec=importlib.util.spec_from_file_location('runner',pathlib.Path(__file__).with_name('discover-4B42A-R2.py')); r=importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
class Tests(unittest.TestCase):
    def test_bytes(self): self.assertEqual(r.sha256_bytes(b'abc'),hashlib.sha256(b'abc').hexdigest())
    def test_file(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)/'x'; p.write_bytes(b'abc'); self.assertEqual(r.sha256_file(p),r.sha256_bytes(b'abc'))
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)/'m'; p.write_bytes(r.canonical({'z':1})); self.assertEqual(r.sha256_file(p),r.sha256_bytes(r.canonical({'z':1})))
    def test_order(self): self.assertEqual(r.canonical({'b':2,'a':1}),r.canonical({'a':1,'b':2}))
    def fixture(self, mode):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t); n='packages/flutter_tools/lib/test/native_assets.dart'; p=root/n; p.parent.mkdir(parents=True); expected=r.sha256_bytes(b'original')
            if mode!='missing': p.write_bytes(b'changed' if mode=='modified' else b'original')
            return r.collect(root,root/'out',{n:expected})
    def test_required(self): self.assertFalse(any(self.fixture('ok')[1].values()))
    def test_missing(self): self.assertEqual(len(self.fixture('missing')[1]['missing']),1)
    def test_modified(self): self.assertEqual(len(self.fixture('modified')[1]['mismatched']),1)
    def test_empty(self): self.assertFalse(r.gate('a','',True)['authorized'])
    def test_wrong(self): self.assertFalse(r.gate('a','b',True)['identity_match'])
    def test_matching(self):
        g=r.gate('a','a',True); self.assertTrue(g['identity_match']); self.assertFalse(g['authorized'])
    def test_invalid(self): self.assertFalse(r.gate('a','a',False)['identity_match'])
    def test_traceback(self): self.assertIn('FileNotFoundError',next(iter(self.fixture('missing')[1]['collection_failures'].values())))
if __name__=='__main__': unittest.main(verbosity=2)
