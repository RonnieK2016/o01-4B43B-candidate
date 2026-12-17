import unittest,struct,copy
import packaging_d43 as p
import objective_d43 as o
class Device(unittest.TestCase):
 def row(self):return dict(cpu=p.CPU,subtype=0,filetype=6,build=[2,15<<16,26<<16],uuid='a',sections={'__TEXT/__text':{'sha256':'a'}},dependencies=[],rpaths=[],signature=[],install_name=None)
 def rows(self):
  r={n:self.row() for n in p.MANDATORY};r['Runner']['filetype']=2
  for n in p.FRAMEWORKS.values():r[n]['install_name']='@rpath/'+n.removeprefix('Frameworks/')
  return r
 def test_inventory(self):p.inventory(self.rows())
 def test_sim(self):
  r=self.rows();r['Runner']['build'][0]=7
  with self.assertRaises(ValueError):p.inventory(r)
 def test_missing(self):
  r=self.rows();del r['Runner']
  with self.assertRaises(ValueError):p.inventory(r)
 def test_debug(self):
  r=self.rows();r['Runner.debug.dylib']=self.row()
  with self.assertRaises(ValueError):p.inventory(r)
 def test_arch(self):
  r=self.rows();r['Runner']['cpu']=7
  with self.assertRaises(ValueError):p.inventory(r)
 def test_strip(self):
  a=self.row();b=copy.deepcopy(a);a['sections']['__DWARF/__debug_info']={'sha256':'b'};p.release_continuity(a,b,'test')
 def test_code(self):
  a=self.row();b=copy.deepcopy(a);b['sections']['__TEXT/__text']['sha256']='b'
  with self.assertRaises(ValueError):p.release_continuity(a,b,'test')
 def test_env(self):self.assertNotIn('FLUTTER_XCODE_CODE_SIGNING_ALLOWED',p.environment({}))
 def test_sign_override(self):
  with self.assertRaises(ValueError):p.environment({'DEVELOPMENT_TEAM':'x'})
 def test_object(self):
  b=struct.pack('<8I',0xfeedfacf,p.CPU,0,1,1,24,0,0)+struct.pack('<6I',0x32,24,2,15<<16,(26<<16)|(5<<8),0);o.object_target(b)
 def test_object_sim(self):
  b=struct.pack('<8I',0xfeedfacf,p.CPU,0,1,1,24,0,0)+struct.pack('<6I',0x32,24,7,15<<16,(26<<16)|(5<<8),0)
  with self.assertRaises(ValueError):o.object_target(b)
 def test_dsym(self):
  b=struct.pack('<8I',0xfeedfacf,p.CPU,0,10,1,24,0,0)+struct.pack('<2I',0x1b,24)+b'a'*16;self.assertEqual(p.dsym_uuid(b),'61'*16)
 def test_dsym_missing(self):
  b=struct.pack('<8I',0xfeedfacf,p.CPU,0,10,0,0,0,0)
  with self.assertRaises(ValueError):p.dsym_uuid(b)
if __name__=='__main__':unittest.main(verbosity=2)
