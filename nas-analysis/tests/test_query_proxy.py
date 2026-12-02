"""Verify same-origin query forwarding without touching a database."""
import http.client
import importlib.util
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

class Upstream(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        body=b'query page' if self.path=='/' else b'\x00binary\xff'
        status=200 if self.path=='/' or self.headers.get('Cookie')=='fsd_session=query-secret' else 401
        self.send_response(status);self.send_header('Content-Length',str(len(body)));self.send_header('Content-Type','application/octet-stream');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body)

    def do_POST(self):
        body=self.rfile.read(int(self.headers['Content-Length']))
        assert self.headers.get('X-FSD-Request')=='1'
        self.send_response(200);self.send_header('Set-Cookie','fsd_session=test; HttpOnly; Secure; SameSite=Strict');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)

class ProxyTest(unittest.TestCase):
    def test_proxy(self):
        source=Path(__file__).resolve().parents[2]/'nas-mysql/receiver/server.py'
        spec=importlib.util.spec_from_file_location('receiver',source)
        receiver=importlib.util.module_from_spec(spec)
        with patch.object(Path,'read_text',return_value='t'*64):spec.loader.exec_module(receiver)
        upstream=ThreadingHTTPServer(('127.0.0.1',0),Upstream)
        os.environ['QUERY_PORT']=str(upstream.server_port)
        server=receiver.Server(('127.0.0.1',0),receiver.Handler)
        for s in [upstream,server]:threading.Thread(target=s.serve_forever,daemon=True).start()
        try:
            def request(path,auth=''):
                c=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                c.request('GET',path,headers={'Cookie':auth});r=c.getresponse();result=(r.status,dict(r.getheaders()),r.read());c.close();return result
            self.assertEqual(request('/analysis')[0],302)
            self.assertEqual(request('/analysis/')[2],b'query page')
            self.assertEqual(request('/analysis/api/body')[0],401)
            r=request('/analysis/api/body','fsd_session=query-secret')
            self.assertEqual(r[0],200);self.assertEqual(r[2],b'\x00binary\xff');self.assertEqual(r[1]['Cache-Control'],'no-store')
            self.assertEqual(request('/healthz')[0],200)
            c=http.client.HTTPConnection('127.0.0.1',server.server_port)
            c.request('POST','/analysis/api/auth/login',body='{}',headers={'Content-Type':'application/json','X-FSD-Request':'1'})
            result=c.getresponse();self.assertEqual(result.status,200);self.assertIn('HttpOnly',result.getheader('Set-Cookie'));self.assertEqual(result.read(),b'{}');c.close()
            c=http.client.HTTPConnection('127.0.0.1',server.server_port)
            c.request('POST','/v1/events',body='{}');result=c.getresponse();self.assertEqual(result.status,401);result.read();c.close()
        finally:
            for s in [upstream,server]:s.shutdown();s.server_close()
            del os.environ['QUERY_PORT']

if __name__=='__main__':unittest.main()
