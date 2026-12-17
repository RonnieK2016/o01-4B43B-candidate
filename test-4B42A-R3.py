import unittest, boundary_r3 as b
class Tests(unittest.TestCase):
    def test_controls(self): self.assertEqual(len(b.controls()['controls']),10)
    def test_denied_never_dispatched(self):
        calls=[]
        with self.assertRaises(PermissionError): b.dispatch(('build',),calls.append)
        self.assertEqual(calls,[])
    def test_exact_settings(self): self.assertEqual(b.dispatch(b.SETTINGS,tuple),b.SETTINGS)
    def test_no_descendant_claim(self): self.assertFalse(b.controls()['descendant_containment'])
if __name__=='__main__': unittest.main(verbosity=2)
