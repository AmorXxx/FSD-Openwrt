"""Read-only input scanner. Replays retained capture files when PCAPs or keys change."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from db import connect, Store
from parser import parse

ROOT=Path(os.getenv('CAPTURE_ROOT','/input/captures'))
KEYS=Path(os.getenv('KEYLOG_ROOT','/input/tls-keylogs'))
STATE=Path(os.getenv('STATE_DIR','/state'))
DEVICE=os.getenv('DEVICE_ID','mu300')
SERIES=os.getenv('ANALYSIS_SERIES','default')
if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',SERIES): raise ValueError('invalid ANALYSIS_SERIES')
LIMIT=int(os.getenv('MAX_INPUT_BYTES',str(4*1024**3)))
TIMEOUT=int(os.getenv('PARSE_TIMEOUT_SECONDS','1800'))
INTERVAL=int(os.getenv('SCAN_INTERVAL_SECONDS','60'))
KEY_LINE=re.compile(rb'^(?:CLIENT_RANDOM|(?:CLIENT|SERVER)_(?:HANDSHAKE_TRAFFIC_SECRET|TRAFFIC_SECRET_\d+)|EXPORTER_SECRET|EARLY_EXPORTER_SECRET|CLIENT_EARLY_TRAFFIC_SECRET) [0-9a-fA-F]{64} [0-9a-fA-F]{64,96}$')


def files(root, extensions):
    now=time.time()
    # Uploaders rename .part to final names only after successful transfer.
    return sorted(p for p in root.rglob('*') if not p.is_symlink() and p.is_file()
        and p.suffix.lower() in extensions and root.resolve() in p.resolve().parents
        and now-p.stat().st_mtime>=5)


def fingerprint(paths):
    h=hashlib.sha256()
    for p in paths:
        stat=p.stat()
        h.update(str(p).encode());h.update(str((stat.st_size,stat.st_mtime_ns)).encode())
    return h.hexdigest()


def bounded_run(args):
    subprocess.run(args,check=True,timeout=TIMEOUT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def analysis(store,pcaps,keys):
    size=sum(p.stat().st_size for p in pcaps)
    if size>LIMIT: raise ValueError('input_limit: increase MAX_INPUT_BYTES or archive a closed capture session; no files deleted')
    if sum(p.stat().st_size for p in keys)>64*1024**2: raise ValueError('keylog_input_limit')
    STATE.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='parse-',dir=STATE) as tmp:
        tmp=Path(tmp); merged=tmp/'merged.pcapng'; secrets=tmp/'keys.log'
        # Large argv is bounded by OS; report failure rather than omit input files.
        bounded_run(['mergecap','-w',str(merged),*[str(p) for p in pcaps]])
        count=0
        with secrets.open('wb') as out:
            for key in keys:
                with key.open('rb') as source:
                    for line in iter(lambda: source.readline(4097),b''):
                        line=line.strip()
                        if KEY_LINE.fullmatch(line): out.write(line+b'\n');count+=1
        secrets.chmod(0o600)
        args=['tshark','-n','-2','-r',str(merged),'-o','tls.keylog_file:'+str(secrets),
              '-o','tcp.desegment_tcp_streams:TRUE','-o','tls.desegment_ssl_records:TRUE',
              '-o','tls.desegment_ssl_application_data:TRUE','-T','pdml']
        for port in os.getenv('TLS_PORTS','443,8444,8445').split(','):
            if not port.isdigit() or not 1<=int(port)<=65535: raise ValueError('invalid TLS_PORTS')
            args.extend(['-d','tcp.port=='+port+',tls'])
        with tempfile.TemporaryFile(dir=tmp) as errors:
            proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=errors)
            timer=threading.Timer(TIMEOUT,proc.kill);timer.start()
            try:
                frames=parse(proc.stdout,store.record,
                    max_body=int(os.getenv('MAX_BODY_BYTES',str(64*1024**2))))
                if proc.wait()!=0: raise ValueError('tshark_failed_or_timed_out')
            finally:
                timer.cancel()
                if proc.poll() is None: proc.kill()
                proc.wait();proc.stdout.close()
        return {'records':store.counts,'packets':frames,'pcap_files':len(pcaps),'pcap_bytes':size,'key_lines':count}


def cycle(store):
    pcaps=files(ROOT,{'.pcap','.pcapng'});keys=files(KEYS,{'.log','.keys','.keylog'})
    stamp=fingerprint(pcaps+keys)
    checkpoint=STATE/('checkpoint-'+SERIES+'.json')
    try: previous=json.loads(checkpoint.read_text())
    except (OSError,ValueError): previous={}
    if previous.get('parser_revision')=='dns-1' and previous.get('fingerprint')==stamp: return
    if (set(previous.get('files',[]))-set(str(p) for p in pcaps) or set(previous.get('keys',[]))-set(str(p) for p in keys)):
        store.status('error',{'error':'retained_capture_removed','message':'恢复原始文件，或为已结束的采集批次设置新的 ANALYSIS_SERIES；旧数据库记录保留'})
        return
    if not pcaps: store.status('waiting',{'message':'等待封存的 PCAP 文件'});return
    store.status('parsing',{'pcap_files':len(pcaps),'key_files':len(keys),'started_at':time.time()})
    try:
        store.begin_snapshot(stamp,[str(p.relative_to(ROOT)) for p in pcaps])
        result=analysis(store,pcaps,keys)
        # Refuse a changed input snapshot; next scan retries it, never commits a mixture.
        if fingerprint(pcaps+keys)!=stamp: raise ValueError('inputs_changed_retry')
        for p in pcaps:
            relative=str(p.relative_to(ROOT))
            store.file(hashlib.sha256(relative.encode()).hexdigest(),relative,p.stat().st_size,'parsed')
        store.connection.commit()
        store.status('ready',{**result,'finished_at':time.time(),'note':'不可解密连接仍已记录；晚到密钥会触发重新解析'})
        checkpoint.parent.mkdir(parents=True,exist_ok=True)
        temporary=checkpoint.with_suffix('.tmp')
        temporary.write_text(json.dumps({'parser_revision':'dns-1','fingerprint':stamp,'files':[str(p) for p in pcaps],'keys':[str(p) for p in keys]}));temporary.replace(checkpoint)
    except Exception as exc:
        store.connection.rollback()
        store.status('error',{'error':str(exc) if isinstance(exc,ValueError) else type(exc).__name__,
                              'retry':True,'files_preserved':True})
        raise


def main():
    os.umask(0o077)
    STATE.mkdir(parents=True,exist_ok=True)
    # Prevent two workers sharing this state directory from replaying concurrently.
    import fcntl
    with (STATE/'worker.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        while True:
            db=None
            try:
                db=connect();cycle(Store(db,DEVICE))
            except Exception as exc:
                print('analysis_retry:',type(exc).__name__,flush=True)
            finally:
                if db: db.close()
            time.sleep(max(5,INTERVAL))

if __name__=='__main__': main()
