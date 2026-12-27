import os,sys,unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
from patch_engine import assess
class T(unittest.TestCase):
 def test_compliant(self):
  a=assess("Windows 11",3,0,0,True,True,True,False,False)
  self.assertTrue(a["compliant"]);self.assertEqual(a["risk_level"],"Low")
 def test_critical(self):
  a=assess("Windows 7",120,4,5,False,False,False,True,True)
  self.assertGreaterEqual(a["risk"],75);self.assertEqual(a["risk_level"],"Critical");self.assertFalse(a["compliant"])
 def test_medium(self):
  a=assess("Windows 10",40,0,2,True,True,True,False,False)
  self.assertIn(a["risk_level"],("Medium","High"))
if __name__=="__main__":unittest.main()
