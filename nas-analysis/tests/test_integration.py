"""Run only against an empty disposable MySQL database (TEST_DB_HOST required)."""
import re
import tempfile
import os,sys,io,json,uuid,time,unittest,importlib.util,threading,urllib.request,urllib.error
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pymysql
from db import Store
from parser import parse
import query

HOST=os.environ['TEST_DB_HOST']
os.environ['DB_HOST']=HOST
def connection():
    return pymysql.connect(host=HOST,user='root',password='',database='fsd_logs',autocommit=False,cursorclass=pymysql.cursors.DictCursor)

class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db=connection()
        for path in [Path('/work/nas-mysql/initdb/10-schema.sql'),Path('/work/nas-analysis/schema.sql')]:
            with cls.db.cursor() as c:
                for sql in re.split(r';\s*(?:\n|$)',path.read_text()):
                    if sql.strip():c.execute(sql)
        with cls.db.cursor() as c:
            for table in ['fsd_traffic_records','fsd_capture_files','fsd_analysis_status','fsd_capture_sets','fsd_event_details','fsd_request_events']:
                c.execute('TRUNCATE TABLE '+table)
        cls.db.commit()
        secrets=Path('/run/secrets');secrets.mkdir(exist_ok=True)
        (secrets/'upload_token').write_text('t'*64);(secrets/'mysql_ingest_password').write_text('dummy')
        spec=importlib.util.spec_from_file_location('receiver','/work/nas-mysql/receiver/server.py')
        cls.receiver=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.receiver)
        cls.original_connect=pymysql.connect
        cls.receiver.pymysql.connect=lambda **kwargs:cls.original_connect(host=HOST,user='root',password='',database='fsd_logs',autocommit=False)
        query.connect=lambda role:cls.original_connect(host=HOST,user='root',password='',database='fsd_logs',autocommit=False,cursorclass=pymysql.cursors.DictCursor)
        query.TOKEN='q'*64
        cls.authdir=tempfile.TemporaryDirectory()
        query.AUTH=query.Auth(Path(cls.authdir.name)/'account.json')
        _,_,cookie=query.AUTH.action('setup',{'token':'q'*64,'password':'test-password'}, {},query.token)
        cls.cookie=cookie.split(';')[0]
        cls.server=query.Server(('127.0.0.1',0),query.Handler)
        threading.Thread(target=cls.server.serve_forever,daemon=True).start()
        cls.url='http://127.0.0.1:'+str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.db.close();cls.authdir.cleanup();pymysql.connect=cls.original_connect

    def test_end_to_end(self):
        store=Store(self.db,'mu300')
        source=Path('/tmp/fsd-analysis-fixture/decoded.xml').read_bytes()
        store.begin_snapshot('a'*64,['test.pcap']);parse(io.BytesIO(source),store.record);self.db.commit()
        with self.db.cursor() as c:
            c.execute('SELECT COUNT(*) n FROM fsd_traffic_records WHERE superseded=FALSE');first=c.fetchone()['n']
        self.assertEqual(first,5)
        store.begin_snapshot('b'*64,['test.pcap','test2.pcap']);parse(io.BytesIO(source),store.record);self.db.commit()
        with self.db.cursor() as c:
            c.execute('SELECT COUNT(*) n FROM fsd_traffic_records WHERE superseded=FALSE');self.assertEqual(c.fetchone()['n'],first)
        meta={'event_id':str(uuid.uuid4()),'device_id':'mu300','event_time':'2026-12-02 12:00:00.000000','event_unix_ms':1796184000000,'success':'REQUEST_RECEIVED','source_ip':'127.0.0.1','source_port':1234,'request_method':'POST','request_path':'/one','body_stored':False,'body_bytes':123456,'planned_action':'reset_http2'}
        self.receiver.validate(meta,b'')
        self.assertFalse(self.receiver.insert(meta,b''));self.assertTrue(self.receiver.insert(meta,b''))
        self.db.commit()
        with self.db.cursor() as c:
            c.execute('SELECT request_body FROM fsd_request_events WHERE event_id=%s',(meta['event_id'],));self.assertIsNone(c.fetchone()['request_body'])
        self.db.commit()
        # No cookie or bearer tokens may authorize query access.
        for auth in ['', 'Bearer '+'t'*64, 'Bearer '+'q'*64]:
            req=urllib.request.Request(self.url+'/api/events',headers={'Authorization':auth})
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(req)
            self.assertEqual(err.exception.code,401)
        def fetch(path):
            req=urllib.request.Request(self.url+path,headers={'Cookie':self.cookie})
            return urllib.request.urlopen(req)
        with fetch('/api/events?kind=http') as res: data=json.load(res)
        self.assertEqual(len(data['rows']),3)
        ident=next(r['id'] for r in data['rows'] if r['path']=='/one')
        with fetch('/api/detail?origin=pcap&id='+str(ident)) as res: detail=json.load(res)
        self.assertEqual(detail['body_preview'],'H2-BODY');self.assertEqual(detail['capture_files'],['test.pcap','test2.pcap'])
        with fetch('/api/body?origin=pcap&id='+str(ident)) as res:self.assertEqual(res.read(),b'H2-BODY')
        with fetch('/api/events?kind=fsd') as res:self.assertEqual(len(json.load(res)['rows']),1)
        # Failed parser work rolls back superseding and does not erase the last good snapshot.
        store.begin_snapshot('c'*64,[]);self.db.rollback()
        with fetch('/api/events?kind=http') as res:self.assertEqual(len(json.load(res)['rows']),3)
        with self.assertRaises(ValueError):self.receiver.validate({**meta,'body_stored':False},b'not allowed')
        with self.assertRaises(ValueError):self.receiver.validate({**meta,'body_stored':True,'body_bytes':999},b'bad')
        # Stale/partial rows from an earlier input ordering are hidden after successful replay.
        with self.db.cursor() as c:
            c.execute("INSERT INTO fsd_traffic_records (identity_key,device_id,kind,time_epoch,details) VALUES (%s,'mu300','connection',1,'{}')",('z'*64,))
        self.db.commit();store.begin_snapshot('d'*64,['test.pcap']);parse(io.BytesIO(source),store.record);self.db.commit()
        with fetch('/api/events?kind=connection') as res:self.assertEqual(len(json.load(res)['rows']),2)

    def test_worker_late_keys_and_failure(self):
        import tempfile, shutil
        import worker
        with tempfile.TemporaryDirectory() as tmp:
            tmp=Path(tmp);worker.ROOT=tmp/'pcaps';worker.KEYS=tmp/'keys';worker.STATE=tmp/'state'
            worker.ROOT.mkdir();worker.KEYS.mkdir();worker.STATE.mkdir()
            os.environ['TLS_PORTS']='18443,18444'
            worker.TIMEOUT=30
            store=Store(self.db,'worker-test')
            for p in Path('/tmp/fsd-analysis-fixture').glob('segment_*.pcap'):
                out=worker.ROOT/p.name;shutil.copyfile(p,out);os.utime(out,(time.time()-30,)*2)
            worker.cycle(store)
            with self.db.cursor() as c:
                c.execute("SELECT COUNT(*) n FROM fsd_traffic_records WHERE device_id='worker-test' AND kind='http' AND superseded=FALSE");self.assertEqual(c.fetchone()['n'],0)
            self.db.commit()
            keys=worker.KEYS/'late.keys';shutil.copyfile('/tmp/fsd-analysis-fixture/tls.keys',keys);os.utime(keys,(time.time()-30,)*2)
            worker.cycle(store)
            with self.db.cursor() as c:
                c.execute("SELECT COUNT(*) n FROM fsd_traffic_records WHERE device_id='worker-test' AND kind='http' AND superseded=FALSE");self.assertEqual(c.fetchone()['n'],3)
            self.db.commit()
            checkpoint=(worker.STATE/'checkpoint-default.json').read_text()
            worker.cycle(store);self.assertEqual((worker.STATE/'checkpoint-default.json').read_text(),checkpoint)
            broken=worker.ROOT/'broken.pcap';broken.write_bytes(b'not a pcap');os.utime(broken,(time.time()-30,)*2)
            with self.assertRaises(Exception):worker.cycle(store)
            with self.db.cursor() as c:
                c.execute("SELECT COUNT(*) n FROM fsd_traffic_records WHERE device_id='worker-test' AND kind='http' AND superseded=FALSE");self.assertEqual(c.fetchone()['n'],3)
                c.execute("SELECT status FROM fsd_analysis_status WHERE device_id='worker-test'");self.assertEqual(c.fetchone()['status'],'error')
            self.db.commit();self.assertTrue(broken.exists())
            self.assertEqual((worker.STATE/'checkpoint-default.json').read_text(),checkpoint)
            broken.unlink();keys.unlink();worker.cycle(store)
            with self.db.cursor() as c:
                c.execute("SELECT status FROM fsd_analysis_status WHERE device_id='worker-test'");self.assertEqual(c.fetchone()['status'],'error')
            self.db.commit()

if __name__=='__main__':unittest.main()
