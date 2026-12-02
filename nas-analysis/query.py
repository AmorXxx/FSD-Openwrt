"""Read-only query service. Password sessions and SELECT-only database account."""
import datetime
import decimal
import hmac
import ipaddress
import json
import os
from pathlib import Path
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from db import connect
from auth import Auth
AUTH=Auth()

WEB=Path(__file__).parent/'web'
TOKEN=None


def token():
    global TOKEN
    if TOKEN is None:
        TOKEN=Path('/run/secrets/query_token').read_text().strip()
        if len(TOKEN)<32: raise RuntimeError('query token too short')
    return TOKEN


def json_value(v):
    if isinstance(v,decimal.Decimal): return float(v)
    if isinstance(v,(datetime.datetime,datetime.date)): return v.isoformat()
    raise TypeError(type(v).__name__)


def timeline(db,q):
    limit=min(100,max(1,int(q.get('limit','50'))));offset=min(100000,max(0,int(q.get('offset','0'))))
    # Legacy device-local timestamps have no timezone; label that uncertainty explicitly.
    legacy_offset=int(os.getenv('LEGACY_UTC_OFFSET_SECONDS','28800'))
    union='''SELECT id, 'pcap' AS origin, CASE WHEN protocol IN ('DNS/UDP','DNS/TCP') THEN 'dns' ELSE kind END AS kind, device_id, time_epoch, source_ip,source_port,
       destination_ip,destination_port,domain,domain_source,protocol,state,method,path
       FROM fsd_traffic_records WHERE superseded=FALSE
       UNION ALL
       SELECT e.event_id AS id, 'fsd' AS origin, 'fsd' AS kind, e.device_id,
       COALESCE(d.event_unix_ms/1000,TIMESTAMPDIFF(MICROSECOND,'1970-01-01',e.event_time)/1000000-%s),
       e.source_ip,e.source_port,d.destination,NULL,e.domain,'FSD',NULL,e.success,e.request_method,e.request_path
       FROM fsd_request_events e LEFT JOIN fsd_event_details d ON e.event_id=d.event_id'''
    where=[];args=[legacy_offset]
    for key,column in [('device','device_id'),('state','state'),('kind','kind')]:
        if q.get(key): where.append(column+'=%s');args.append(q[key][:128])
    if q.get('ip'):
        ipaddress.ip_address(q['ip']);where.append('(source_ip=%s OR destination_ip=%s)');args.extend([q['ip'],q['ip']])
    for key in ['domain','path']:
        if q.get(key): where.append(key+' LIKE %s');args.append('%'+q[key][:512]+'%')
    for key,op in [('from','>='),('to','<=')]:
        if q.get(key): where.append('time_epoch'+op+'%s');args.append(decimal.Decimal(q[key]))
    sql='SELECT * FROM ('+union+') timeline'+(' WHERE '+' AND '.join(where) if where else '')
    sql+=' ORDER BY time_epoch DESC,origin DESC,id DESC LIMIT %s OFFSET %s'
    with db.cursor() as c:
        c.execute(sql,args+[limit+1,offset]);rows=c.fetchall()
    return {'rows':rows[:limit],'has_more':len(rows)>limit,'offset':offset,'limit':limit}


def detail(db,origin,ident):
    with db.cursor() as c:
        if origin=='pcap':
            c.execute('SELECT id,identity_key,device_id,kind,time_epoch,source_ip,source_port,destination_ip,destination_port,domain,domain_source,protocol,state,method,path,details,OCTET_LENGTH(body) AS stored_body_bytes,SUBSTRING(body,1,4096) AS preview FROM fsd_traffic_records WHERE id=%s',(int(ident),))
        elif origin=='fsd':
            c.execute('SELECT e.event_id,e.device_id,e.event_time,e.success,e.source_ip,e.source_port,e.domain,e.sni,e.request_method,e.request_path,e.error,d.event_unix_ms,d.body_stored,d.body_bytes,d.destination,d.planned_action,OCTET_LENGTH(e.request_body) AS stored_body_bytes,SUBSTRING(e.request_body,1,4096) AS preview FROM fsd_request_events e LEFT JOIN fsd_event_details d ON e.event_id=d.event_id WHERE e.event_id=%s',(ident,))
        else: raise ValueError('invalid origin')
        row=c.fetchone()
        if not row: return None
        data=row.pop('preview',None)
        row['body_preview']=None if data is None else data.decode('utf-8','replace')
        row['preview_truncated']=(row.get('stored_body_bytes') or 0)>4096
        if isinstance(row.get('details'),str): row['details']=json.loads(row['details'])
        # Candidates, never silently merged: tuple+method+path+time may still be ambiguous.
        if origin=='fsd' and row.get('event_unix_ms') and row.get('request_path'):
            epoch=row['event_unix_ms']/1000
            c.execute("SELECT id,time_epoch,domain,state FROM fsd_traffic_records WHERE superseded=FALSE AND kind='http' AND device_id=%s AND source_ip=%s AND source_port=%s AND method=%s AND path=%s AND time_epoch BETWEEN %s AND %s ORDER BY ABS(time_epoch-%s) LIMIT 10",
                (row['device_id'],row['source_ip'],row['source_port'],row['request_method'],row['request_path'],epoch-2,epoch+2,epoch))
            row['pcap_candidates']=c.fetchall();row['correlation']='candidate_only'
        if origin=='pcap' and row.get('details',{}).get('capture_set'):
            c.execute('SELECT files FROM fsd_capture_sets WHERE device_id=%s AND set_key=%s',(row['device_id'],row['details']['capture_set']))
            captured=c.fetchone()
            if captured: row['capture_files']=json.loads(captured['files'])
        return row


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass

    def setup(self):
        super().setup();self.connection.settimeout(15)

    def send(self,status,data,mime='application/json; charset=utf-8',download=False,cookie=None):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False,default=json_value).encode()
        self.send_response(status)
        self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if download: self.send_header('Content-Disposition','attachment; filename="request-body.bin"')
        if cookie: self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(data)

    def do_POST(self):
        # A custom header and JSON prevent cross-origin form submissions. No CORS is enabled.
        if self.headers.get('X-FSD-Request')!='1' or self.headers.get('Content-Type','').split(';')[0]!='application/json':
            return self.send(403,{'error':'invalid_request'})
        if not self.path.startswith('/api/auth/'):
            return self.send(404,{'error':'not_found'})
        try:
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1: raise ValueError('invalid_length')
            size=int(self.headers['Content-Length'])
            if not 0<size<=4096: raise ValueError('invalid_length')
            data=json.loads(self.rfile.read(size))
            if not isinstance(data,dict): raise ValueError('invalid_request')
            status,result,cookie=AUTH.action(self.path[len('/api/auth/'):],data,self.headers,token)
            return self.send(status,result,cookie=cookie)
        except (ValueError,TypeError,UnicodeError) as e:
            return self.send(400,{'error':str(e)})
        except OSError:
            return self.send(503,{'error':'账号存储不可用'})

    def do_GET(self):
        url=urlsplit(self.path);path=url.path
        if path in ('/','/index.html','/app.js','/style.css'):
            name='index.html' if path=='/' else path.lstrip('/')
            mime={'index.html':'text/html; charset=utf-8','app.js':'text/javascript; charset=utf-8','style.css':'text/css; charset=utf-8'}[name]
            return self.send(200,(WEB/name).read_bytes(),mime)
        if path=='/api/auth/status':
            return self.send(200,{'configured':AUTH.configured(),'authenticated':AUTH.valid(self.headers),'username':'admin'})
        if not AUTH.valid(self.headers):
            return self.send(401,{'error':'请先登录'})
        q={k:v[-1] for k,v in parse_qs(url.query).items()}
        db=None
        try:
            db=connect('query')
            if path=='/api/events': return self.send(200,timeline(db,q))
            if path=='/api/detail':
                row=detail(db,q.get('origin',''),q.get('id',''))
                return self.send(200 if row else 404,row or {'error':'记录不存在'})
            if path=='/api/status':
                with db.cursor() as c:
                    c.execute('SELECT * FROM fsd_analysis_status ORDER BY updated_at DESC');rows=c.fetchall()
                    for row in rows:
                        if isinstance(row['details'],str): row['details']=json.loads(row['details'])
                return self.send(200,{'workers':rows})
            if path=='/api/files':
                offset=min(100000,max(0,int(q.get('offset','0'))))
                with db.cursor() as c:
                    c.execute('SELECT * FROM fsd_capture_files ORDER BY id DESC LIMIT 100 OFFSET %s',(offset,));rows=c.fetchall()
                return self.send(200,{'rows':rows})
            if path=='/api/body':
                with db.cursor() as c:
                    if q.get('origin')=='pcap': c.execute('SELECT body AS body FROM fsd_traffic_records WHERE id=%s',(int(q['id']),))
                    elif q.get('origin')=='fsd': c.execute('SELECT request_body AS body FROM fsd_request_events WHERE event_id=%s',(q['id'],))
                    else: raise ValueError('invalid origin')
                    row=c.fetchone()
                if not row or row['body'] is None: return self.send(404,{'error':'未保存正文'})
                return self.send(200,row['body'],'application/octet-stream',True)
            return self.send(404,{'error':'not_found'})
        except (ValueError,KeyError,decimal.InvalidOperation): return self.send(400,{'error':'查询参数无效'})
        except Exception: return self.send(503,{'error':'数据库暂不可用或尚未完成迁移'})
        finally:
            if db: db.close()


class Server(ThreadingHTTPServer):
    daemon_threads=True
    slots=threading.BoundedSemaphore(2)
    def process_request(self,request,address):
        if not self.slots.acquire(False): self.shutdown_request(request);return
        try: super().process_request(request,address)
        except Exception: self.slots.release();raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

if __name__=='__main__':
    token()
    Server((os.getenv('LISTEN_HOST','127.0.0.1'),int(os.getenv('LISTEN_PORT','18081'))),Handler).serve_forever()
