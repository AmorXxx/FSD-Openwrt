import hashlib
import json
import os
from pathlib import Path
import pymysql


def connect(role='analysis'):
    return pymysql.connect(host=os.getenv('DB_HOST', '127.0.0.1'),
        port=int(os.getenv('DB_PORT', '13306')), user='fsd_'+role,
        password=Path('/run/secrets/mysql_'+role+'_password').read_text().strip(),
        database='fsd_logs', charset='utf8mb4', autocommit=False,
        cursorclass=pymysql.cursors.DictCursor,
        ssl_ca='/run/secrets/mysql_tls_ca', ssl_verify_cert=True, ssl_verify_identity=True,
        connect_timeout=5, read_timeout=60, write_timeout=60, local_infile=False)


class Store:
    def __init__(self, connection, device):
        self.connection, self.device = connection, device
        self.series=os.getenv('ANALYSIS_SERIES','default')
        self.capture_set=None

    def status(self, state, details):
        with self.connection.cursor() as c:
            c.execute('INSERT INTO fsd_analysis_status VALUES (%s,%s,%s,CURRENT_TIMESTAMP) '
                      'ON DUPLICATE KEY UPDATE status=VALUES(status),details=VALUES(details),updated_at=CURRENT_TIMESTAMP',
                      (self.device, state, json.dumps(details)))
        self.connection.commit()

    def file(self, key, path, size, state, error=None):
        with self.connection.cursor() as c:
            c.execute('INSERT INTO fsd_capture_files (device_id,file_key,relative_path,size_bytes,status,error) '
                      'VALUES (%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE status=VALUES(status),error=VALUES(error)',
                      (self.device,key,path,size,state,error))

    def begin_snapshot(self, stamp, files):
        self.capture_set=stamp
        self.counts={"connections":0,"http":0,"complete":0,"partial":0,"unresolved":0}
        with self.connection.cursor() as c:
            c.execute('INSERT INTO fsd_capture_sets VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE files=VALUES(files)',(self.device,stamp,json.dumps(files)))
            c.execute('UPDATE fsd_traffic_records SET superseded=TRUE WHERE device_id=%s AND series=%s',(self.device,self.series))

    def record(self, r):
        r['identity_key']=hashlib.sha256((self.series+':'+r['identity_key']).encode()).hexdigest()
        if r['details'].get('connection_key'):
            r['details']['connection_key']=hashlib.sha256((self.series+':'+r['details']['connection_key']).encode()).hexdigest()
        if len(r.get('domain') or '')>253:
            r['domain']=r['domain'][:253];r['details']['domain_truncated']=True
        if len((r.get('path') or '').encode())>32768:
            r['path']=r['path'].encode()[:32768].decode('utf-8','ignore')
            r['details']['path_truncated']=True;r['state']='partial'
        if r['kind']=='connection':
            self.counts['connections']+=1
            if r['state']=='encrypted_or_unknown': self.counts['unresolved']+=1
        else:
            self.counts['http']+=1
            self.counts[r['state']]+=1
        r['details']['capture_set']=self.capture_set
        r['series']=self.series
        r['superseded']=False
        fields = ['identity_key','series','superseded','kind','time_epoch','source_ip','source_port','destination_ip',
                  'destination_port','domain','domain_source','protocol','state','method','path']
        values = [r.get(k) for k in fields]+[self.device,json.dumps(r['details']),r.get('body')]
        columns=fields+['device_id','details','body']
        with self.connection.cursor() as c:
            c.execute('INSERT INTO fsd_traffic_records ('+','.join(columns)+') VALUES ('+
                      ','.join(['%s']*len(columns))+') ON DUPLICATE KEY UPDATE '+
                      ','.join(k+'=VALUES('+k+')' for k in fields[1:]+['details','body']), values)
