import http.client, importlib.util, sys, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import query
from auth import Auth
class HttpTest(unittest.TestCase):
 def test_http(self):
  with tempfile.TemporaryDirectory() as tmp,patch.object(query,'AUTH',Auth(Path(tmp)/'account.json')),patch.object(query,'TOKEN','x'*64):
   s=query.Server(('127.0.0.1',0),query.Handler);threading.Thread(target=s.serve_forever,daemon=True).start()
   def req(method,path,body=None,headers={}):
    c=http.client.HTTPConnection('127.0.0.1',s.server_port);c.request(method,path,body,headers);r=c.getresponse();result=r.status,dict(r.getheaders()),r.read();c.close();return result
   try:
    self.assertEqual(req('GET','/api/events',headers={'Authorization':'Bearer '+'x'*64})[0],401)
    self.assertEqual(req('POST','/api/auth/login','{}',{'Content-Type':'application/json'})[0],403)
    r=req('POST','/api/auth/setup','{"token":"'+'x'*64+'","password":"test-password"}',{'Content-Type':'application/json','X-FSD-Request':'1'})
    self.assertEqual(r[0],200);cookie=r[1]['Set-Cookie'].split(';')[0]
    self.assertIn(b'"authenticated": true',req('GET','/api/auth/status',headers={'Cookie':cookie})[2])
    self.assertEqual(req('GET','/api/events',headers={'Authorization':'Bearer '+'x'*64})[0],401)
    self.assertEqual(req('POST','/api/auth/logout','{}',{'Cookie':cookie,'Content-Type':'application/json','X-FSD-Request':'1'})[0],200)
    self.assertEqual(req('GET','/api/events',headers={'Cookie':cookie})[0],401)
   finally:s.shutdown();s.server_close()
if __name__=='__main__':unittest.main()
