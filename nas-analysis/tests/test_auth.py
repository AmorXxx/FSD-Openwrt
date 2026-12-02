import sys, tempfile, unittest, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from auth import Auth
class AuthTest(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.a=Auth(Path(self.tmp.name)/'account.json')
 def tearDown(self): self.tmp.cleanup()
 def call(self,action,data={},headers={}): return self.a.action(action,data,headers,lambda:'bootstrap-secret')
 def test_lifecycle(self):
  self.assertEqual(self.call('setup',{'token':'wrong','password':'password-test'})[0],401)
  r=self.call('setup',{'token':'bootstrap-secret','password':'password-test'});self.assertEqual(r[0],200)
  h={'Cookie':r[2].split(';')[0]};self.assertTrue(self.a.valid(h))
  self.assertIn('HttpOnly',r[2]);self.assertIn('Secure',r[2]);self.assertIn('SameSite=Strict',r[2])
  self.assertNotIn('password-test',self.a.path.read_text());self.assertEqual(self.a.path.stat().st_mode&0o777,0o600)
  self.assertEqual(self.call('setup',{'token':'bootstrap-secret','password':'other-password'})[0],409)
  self.assertEqual(self.call('login',{'password':'wrong'})[0],401)
  second=self.call('login',{'username':'admin','password':'password-test'})
  self.assertEqual(second[0],200)
  changed=self.call('password',{'password':'password-test','new_password':'new-password-test'},h)
  self.assertEqual(changed[0],200);self.assertFalse(self.a.valid(h));self.assertFalse(self.a.valid({'Cookie':second[2].split(';')[0]}))
  fresh={'Cookie':changed[2].split(';')[0]};self.assertTrue(self.a.valid(fresh))
  self.call('logout',{},fresh);self.assertFalse(self.a.valid(fresh))
  self.assertTrue(Auth(self.a.path).check('new-password-test'))
 def test_rate_limit(self):
  for _ in range(5):self.call('setup',{'token':'wrong'})
  self.assertEqual(self.call('setup',{'token':'wrong'})[0],429)
 def test_expiry_and_password_length(self):
  with self.assertRaises(ValueError):self.a.save('short')
  self.a.sessions['expired']=time.time()-1
  self.assertFalse(self.a.valid({'Cookie':'fsd_session=expired'}))
if __name__=='__main__':unittest.main()
