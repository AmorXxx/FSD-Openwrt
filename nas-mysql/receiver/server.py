"""Authenticated event ingestion. One JSON metadata line followed by raw body bytes."""
import datetime
import hmac
import ipaddress
import json
import os
import socket
import threading
import uuid
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import pymysql

TOKEN = Path('/run/secrets/upload_token').read_text().strip()
PASSWORD = Path('/run/secrets/mysql_ingest_password').read_text().strip()
MAX_BODY = 64 * 1024 * 1024
MAX_META = 65536
STATES = {'TLS_HANDSHAKE_FAILED', 'REQUEST_INCOMPLETE', 'REQUEST_RECEIVED'}
if len(TOKEN) < 32:
    raise RuntimeError('Upload token is missing or too short')


def validate(meta, body):
    if str(uuid.UUID(meta['event_id'])) != meta['event_id']:
        raise ValueError('Invalid event UUID')
    ipaddress.ip_address(meta['source_ip'])
    datetime.datetime.strptime(meta['event_time'], '%Y-%m-%d %H:%M:%S.%f')
    if meta['success'] not in STATES or meta['device_id'] != os.environ.get('DEVICE_ID', 'mu300'):
        raise ValueError('Invalid event identity or result')
    port = meta.get('source_port')
    if port is not None and (type(port) is not int or not 0 <= port <= 65535):
        raise ValueError('Invalid source port')
    for key, maximum in [('device_id', 128), ('domain', 253), ('sni', 253), ('request_method', 32), ('request_path', 32768), ('error', 8192)]:
        value = meta.get(key)
        if value is not None and (not isinstance(value, str) or len(value.encode('utf-8')) > maximum):
            raise ValueError('Invalid metadata field')
    stored=meta.get('body_stored',True)
    count=meta.get('body_bytes',len(body))
    if type(stored) is not bool or type(count) is not int or count<0:
        raise ValueError('Invalid body metadata')
    if (not stored and body) or (stored and count!=len(body)):
        raise ValueError('Body metadata mismatch')
    stamp=meta.get('event_unix_ms')
    if stamp is not None and (type(stamp) is not int or not 0<stamp<32503680000000):
        raise ValueError('Invalid timestamp')
    if meta.get('planned_action','') not in ('','return_json','close_http1','reset_http2'):
        raise ValueError('Invalid action')
    if not isinstance(meta.get('destination',''),str) or len(meta.get('destination',''))>80:
        raise ValueError('Invalid destination')
    if meta['success'] == 'TLS_HANDSHAKE_FAILED':
        if body or meta.get('request_path') is not None or meta.get('request_method') is not None:
            raise ValueError('TLS failure cannot contain an HTTP request')
    elif not meta.get('request_path') or not meta.get('request_method'):
        raise ValueError('Missing HTTP request metadata')


def insert(meta, body):
    connection = pymysql.connect(
        host=os.environ['DB_HOST'], port=int(os.environ.get('DB_PORT', '13306')), user='fsd_ingest', password=PASSWORD,
        database='fsd_logs', charset='utf8mb4', autocommit=False,
        ssl_ca='/run/secrets/mysql_tls_ca', ssl_verify_cert=True, ssl_verify_identity=True,
        connect_timeout=5, read_timeout=30, write_timeout=30, local_infile=False)
    try:
        columns = ['event_id', 'device_id', 'event_time', 'success', 'source_ip', 'source_port',
                   'domain', 'sni', 'request_method', 'request_path', 'error']
        values = [meta.get(key) for key in columns]
        values.append(None if meta['success'] == 'TLS_HANDSHAKE_FAILED' or not meta.get('body_stored',True) else body)
        with connection.cursor() as cursor:
            cursor.execute('INSERT INTO fsd_request_events (' + ','.join(columns) + ',request_body) VALUES (' + ','.join(['%s'] * len(values)) + ')', values)
            cursor.execute('INSERT INTO fsd_event_details (event_id,event_unix_ms,body_stored,body_bytes,destination,planned_action) VALUES (%s,%s,%s,%s,%s,%s)',
                (meta['event_id'],meta.get('event_unix_ms'),meta.get('body_stored',True),meta.get('body_bytes',len(body)),meta.get('destination'),meta.get('planned_action')))
        connection.commit()
        return False
    except pymysql.err.IntegrityError as error:
        connection.rollback()
        if error.args[0] != 1062:
            raise
        # This schema has only one unique key: the producer-generated event UUID.
        return True
    finally:
        connection.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *args):
        pass  # Never log request payloads, tokens or SQL errors containing data.

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.close_connection = True
        self.wfile.write(data)

    def do_GET(self):
        if os.environ.get('QUERY_PORT') and self.path == '/analysis':
            self.send_response(302)
            self.send_header('Location','/analysis/')
            self.send_header('Content-Length','0')
            self.send_header('Connection','close')
            self.end_headers();self.close_connection=True
            return
        if os.environ.get('QUERY_PORT') and self.path.startswith('/analysis/'):
            return self.proxy_query()
        self.reply(200 if self.path == '/healthz' else 404, {'ok': self.path == '/healthz'})

    def proxy_query(self):
        # Fixed loopback upstream; same-host UI without exposing another port.
        port=int(os.environ['QUERY_PORT'])
        if not 1<=port<=65535: return self.reply(503,{'error':'query_unavailable'})
        body=None
        if self.command=='POST':
            try:
                if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1: raise ValueError()
                size=int(self.headers['Content-Length'])
                if not 0<size<=4096: raise ValueError()
                body=self.rfile.read(size)
            except ValueError: return self.reply(400,{'error':'invalid_length'})
        request=urllib.request.Request('http://127.0.0.1:'+str(port)+self.path[len('/analysis'):],
            data=body,method=self.command,headers={k:self.headers[k] for k in ('Cookie','Content-Type','X-FSD-Request') if self.headers.get(k)})
        try:
            try: upstream=urllib.request.urlopen(request,timeout=60)
            except urllib.error.HTTPError as error: upstream=error
            with upstream:
                self.send_response(upstream.status)
                for key in ('Content-Type','Content-Length','Content-Disposition','Cache-Control','X-Content-Type-Options','Content-Security-Policy','Referrer-Policy','Set-Cookie'):
                    if upstream.headers.get(key): self.send_header(key,upstream.headers[key])
                self.send_header('Connection','close');self.end_headers();self.close_connection=True
                while True:
                    chunk=upstream.read(65536)
                    if not chunk: break
                    self.wfile.write(chunk)
        except (OSError,ValueError):
            self.close_connection=True
        return

    def do_POST(self):
        if os.environ.get('QUERY_PORT') and self.path.startswith('/analysis/'):
            return self.proxy_query()
        if self.path != '/v1/events':
            return self.reply(404, {'error': 'not_found'})
        auth = self.headers.get('Authorization', '')
        if not hmac.compare_digest(auth.encode(), ('Bearer ' + TOKEN).encode()):
            return self.reply(401, {'error': 'unauthorized'})
        self.connection.settimeout(90)
        try:
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
                return self.reply(400, {'error': 'content_length_required'})
            size = int(self.headers['Content-Length'])
            if not 0 < size <= MAX_BODY + MAX_META:
                return self.reply(413, {'error': 'event_too_large'})
            line = self.rfile.readline(min(size, MAX_META) + 1)
            if len(line) > size or len(line) > MAX_META or not line.endswith(b'\n'):
                return self.reply(400, {'error': 'invalid_metadata'})
            remaining = size - len(line)
            if remaining > MAX_BODY:
                return self.reply(413, {'error': 'event_too_large'})
            body = self.rfile.read(remaining)
            if len(body) != remaining:
                return self.reply(503, {'error': 'incomplete_upload'})
            meta = json.loads(line)
            validate(meta, body)
        except (ValueError, KeyError, TypeError, UnicodeError):
            return self.reply(400, {'error': 'invalid_event'})
        except (OSError, socket.timeout):
            return
        try:
            duplicate = insert(meta, body)
        except pymysql.MySQLError:
            return self.reply(503, {'error': 'database_unavailable'})
        self.reply(200, {'event_id': meta['event_id'], 'stored': True, 'duplicate': duplicate})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8
    slots = threading.BoundedSemaphore(2)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        print('request_failed', flush=True)


if __name__ == '__main__':
    Server((os.environ.get('LISTEN_HOST', '127.0.0.1'), int(os.environ.get('LISTEN_PORT', '18080'))), Handler).serve_forever()
