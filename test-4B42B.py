import unittest,copy
from packaging_b42 import *
class Tests(unittest.TestCase):
    def setUp(self):
        self.rows={n:dict(arch='arm64',build='platform IOSSIMULATOR\nminos 15.0',signature='adhoc') for n in MANDATORY|{'Runner.debug.dylib'}}
        self.p=dict(raw_sha256=RAW,asset=ASSET,path='sqlite3.framework/sqlite3',hook_input='fixture',hook_output='fixture',intermediate_sha256='fixture',final_sha256='fixture',transformation_log='fixture')
    def test_positive(self): verify_inventory(self.rows);verify_provenance(self.p);self.assertEqual(environment({}),OVERRIDES)
    def test_hash(self): self.p['raw_sha256']='bad';self.assertRaises(ValueError,verify_provenance,self.p)
    def test_platform(self): self.rows['Runner']['build']='platform IOS\nminos 15.0';self.assertRaises(ValueError,verify_inventory,self.rows)
    def test_arch(self):
        for a in ('x86_64','arm64 x86_64'):
            self.rows['Runner']['arch']=a;self.assertRaises(ValueError,verify_inventory,self.rows)
    def test_missing(self): del self.rows['Runner'];self.assertRaises(ValueError,verify_inventory,self.rows)
    def test_extra(self): self.rows['other']=self.rows['Runner'];self.assertRaises(ValueError,verify_inventory,self.rows)
    def test_asset(self): self.p['asset']='wrong';self.assertRaises(ValueError,verify_provenance,self.p)
    def test_env(self): self.assertRaises(ValueError,environment,{'FLUTTER_XCODE_ARCHS':'x86_64'})
    def test_provenance(self): self.p['transformation_log']='';self.assertRaises(ValueError,verify_provenance,self.p)
    def test_signature(self): self.rows['Runner']['signature']='distribution';self.assertRaises(ValueError,verify_inventory,self.rows)
if __name__=='__main__': unittest.main()
