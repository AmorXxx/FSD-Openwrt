"""Disposable-container integration fixture: real TLS 1.3 HTTP/1 + multiplexed H2."""
import os,sys,ssl,socket,threading,subprocess,time,io,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from parser import parse
from h2.connection import H2Connection
from h2.config import H2Configuration
from h2.events import RequestReceived,StreamEnded,ResponseReceived,DataReceived

base=Path('/tmp/fsd-analysis-fixture');base.mkdir(exist_ok=True)
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(base/'key.pem'),'-out',str(base/'cert.pem'),'-subj','/CN=fixture.test','-days','1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
keylog=base/'tls.keys'
if keylog.exists():keylog.unlink()
errors=[]
def serve(port,h2=False):
    try:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(base/'cert.pem',base/'key.pem');ctx.keylog_filename=str(keylog)
        ctx.set_alpn_protocols(['h2' if h2 else 'http/1.1'])
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);sock.bind(('127.0.0.1',port));sock.listen()
            raw,_=sock.accept()
            with ctx.wrap_socket(raw,server_side=True) as conn:
                if h2:
                    h=H2Connection(config=H2Configuration(client_side=False));h.initiate_connection();conn.sendall(h.data_to_send());ended=0
                    while ended<2:
                        for event in h.receive_data(conn.recv(65536)):
                            if isinstance(event,StreamEnded):
                                ended+=1;h.send_headers(event.stream_id,[(':status','200'),('content-length','8')]);h.send_data(event.stream_id,b'RESPONSE',end_stream=True)
                        conn.sendall(h.data_to_send())
                else:
                    data=b''
                    while b'\r\n\r\n' not in data or not data.endswith(b'hello-body'):
                        data+=conn.recv(65536)
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nRESPONSE')
    except Exception as e:errors.append(e)

pcap=base/'all.pcap'
capture=subprocess.Popen(['tcpdump','-i','lo','-s','0','-U','-w',str(pcap),'tcp port 18443 or tcp port 18444'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
time.sleep(.5)
for port,h2 in [(18443,False),(18444,True)]:
    t=threading.Thread(target=serve,args=(port,h2));t.start();time.sleep(.2)
    ctx=ssl._create_unverified_context();ctx.set_alpn_protocols(['h2' if h2 else 'http/1.1'])
    with ctx.wrap_socket(socket.create_connection(('127.0.0.1',port)),server_hostname='fixture.test') as conn:
        if not h2:
            conn.sendall(b'POST /binary?q=1 HTTP/1.1\r\nHost: fixture.test\r\nContent-Length: 10\r\n\r\nhello-body');conn.recv(65536)
        else:
            h=H2Connection();h.initiate_connection()
            h.send_headers(1,[(':method','POST'),(':scheme','https'),(':authority','fixture.test'),(':path','/one')])
            h.send_headers(3,[(':method','GET'),(':scheme','https'),(':authority','fixture.test'),(':path','/two')],end_stream=True)
            h.send_data(1,b'H2-BODY',end_stream=True);conn.sendall(h.data_to_send());ended=0
            while ended<2:
                data=conn.recv(65536)
                if not data:break
                for e in h.receive_data(data):
                    if isinstance(e,StreamEnded):ended+=1
    t.join(5);assert not t.is_alive()
time.sleep(1);capture.send_signal(2);capture.communicate(timeout=5)
assert not errors,errors

def decode(keys):
    cmd=['tshark','-n','-2','-r',str(pcap),'-d','tcp.port==18443,tls','-d','tcp.port==18444,tls','-T','pdml']
    if keys:cmd+=['-o','tls.keylog_file:'+str(keylog)]
    proc=subprocess.run(cmd,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    (base/('decoded.xml' if keys else 'encrypted.xml')).write_bytes(proc.stdout)
    rows=[];parse(io.BytesIO(proc.stdout),rows.append);return rows
before=decode(False);after=decode(True)
assert not [r for r in before if r['kind']=='http'],before
requests={r['path']:r for r in after if r['kind']=='http'}
assert set(requests)=={'/binary?q=1','/one','/two'},requests
assert requests['/binary?q=1']['body']==b'hello-body',requests
assert requests['/one']['body']==b'H2-BODY',requests
assert requests['/two']['body']==b'',requests
assert all(r['state']=='complete' for r in requests.values()),requests
# Physical segment split followed by merge must recover the same HTTP records.
subprocess.run(['editcap','-c','8',str(pcap),str(base/'segment.pcap')],check=True,stdout=subprocess.DEVNULL)
segments=sorted(base.glob('segment_*.pcap'))
subprocess.run(['mergecap','-w',str(base/'merged.pcapng'),*[str(p) for p in segments]],check=True)
original=pcap;pcap=base/'merged.pcapng'
assert decode(True)==after
print('PASS real TLS1.3/H1/H2: encrypted metadata, late keys, two H2 streams, response isolation, split-file reassembly')
