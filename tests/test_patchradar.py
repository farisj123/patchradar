import json,os,sys,tempfile,threading,time,unittest,urllib.error,urllib.request
from unittest import mock
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
os.environ['DATABASE_PATH']=tempfile.mktemp(suffix='.db')
import app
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
class EmailAndHealth(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  app.init()
  cls.server=app.ThreadingHTTPServer(('127.0.0.1',0),app.H);cls.port=cls.server.server_address[1]
  threading.Thread(target=cls.server.serve_forever,daemon=True).start();time.sleep(.2)
 @classmethod
 def tearDownClass(cls):cls.server.shutdown()
 def req(self,path,data=None,cookie=None):
  r=urllib.request.Request(f'http://127.0.0.1:{self.port}'+path,
   data=json.dumps(data).encode() if data is not None else None,
   headers={'Content-Type':'application/json',**({'Cookie':cookie} if cookie else {})},
   method='POST' if data is not None else 'GET')
  try:
   with urllib.request.urlopen(r) as x:return x.status,json.loads(x.read()),x.headers.get('Set-Cookie','')
  except urllib.error.HTTPError as e:return e.code,json.loads(e.read()),''
 def test_demo_recipients_never_sent_to_brevo(self):
  with mock.patch.dict(os.environ,{'BREVO_API_KEY':'test-key','BREVO_SENDER_EMAIL':'sender@real.example.org'}), \
       mock.patch.object(app.urllib.request,'urlopen') as send:
   for to in ('demo@patchradar.app','admin@patchradar.app','anyone@patchradar.app',
              't@example.com','t@example.net','t@example.org','t@host.test','t@host.invalid'):
    self.assertTrue(app.is_demo_recipient(to),to)
    self.assertEqual(app.email(to,'s','b'),'skipped (demo account)')
   send.assert_not_called()
 def test_real_recipient_still_sent(self):
  with mock.patch.dict(os.environ,{'BREVO_API_KEY':'test-key','BREVO_SENDER_EMAIL':'sender@real.example.org'}), \
       mock.patch.object(app.urllib.request,'urlopen') as send:
   self.assertFalse(app.is_demo_recipient('person@company.co.uk'))
   self.assertEqual(app.email('person@company.co.uk','s','b'),'sent');send.assert_called_once()
 def test_health_endpoint(self):
  for path in ('/api/health','/health'):
   s,d,_=self.req(path);self.assertEqual(s,200);self.assertTrue(d['ok'])
   self.assertEqual(d['app'],'PatchRadar');self.assertEqual(d['database'],'sqlite')
   self.assertIn('email_configured',d)
 def test_demo_device_email_skipped_not_failed(self):
  s,d,c=self.req('/api/signin',{'email':'demo@patchradar.app','password':'DemoUser2026!'})
  self.assertEqual(s,200)
  s,d,_=self.req('/api/devices',{'hostname':'DEMO-LAPTOP-1','owner_name':'Demo','dept':'IT',
   'os_name':'Windows 11','days':3,'crit':0,'imp':0,'encryption':True,'antivirus':True,
   'firewall':True,'admin_user':False,'internet':False},c.split(';')[0])
  self.assertEqual(s,201);self.assertIn('skipped (demo account)',d['message'])
  self.assertNotIn('failed',d['message'])
if __name__=="__main__":unittest.main()
