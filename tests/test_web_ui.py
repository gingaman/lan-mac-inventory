import http.client
import json
import threading
import unittest
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from web_ui import Handler

class WebTests(unittest.TestCase):
    def setUp(self):
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.origin="http://127.0.0.1:"+str(self.server.server_port)
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join()
    def request(self,method,path,body=None,headers=None):
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port)
        try:
            c.request(method,path,body,headers or {})
            r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def test_page(self):
        status,body=self.request("GET","/")
        self.assertEqual(status,200);self.assertIn(b"LAN MAC Inventory",body)
    def test_bad_host(self):
        self.assertEqual(self.request("GET","/api/status",headers={"Host":"example.com"})[0],403)
    def test_cross_origin(self):
        self.assertEqual(self.request("POST","/api/inventory","{}",{"Origin":"https://example.com","Content-Type":"application/json"})[0],403)
    def test_cache(self):
        with patch("web_ui.inventory",return_value={"devices":[],"vendor_count":0,"mode":"cache"}) as fake:
            status,body=self.request("POST","/api/inventory",'{"mode":"cache"}',{"Origin":self.origin,"Content-Type":"application/json"})
            self.assertEqual(status,200);self.assertEqual(json.loads(body)["devices"],[]);fake.assert_called_once_with(None)
    def test_active_missing_subnet(self):
        with patch("web_ui.inventory") as fake:
            status,_=self.request("POST","/api/inventory",'{"mode":"active"}',{"Origin":self.origin,"Content-Type":"application/json"})
            self.assertEqual(status,400);fake.assert_not_called()
