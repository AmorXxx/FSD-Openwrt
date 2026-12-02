import io
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from parser import parse


def field(name,show='',value=None):
    import xml.sax.saxutils as x
    return '<field name="'+name+'" show="'+x.escape(str(show),{'"':'&quot;'})+'"'+(' value="'+value+'"' if value is not None else '')+'/>'


def packet(ts,extra='',stream='0',src='192.0.2.10',dst='192.0.2.20',port='50000',dest='443'):
    return '<packet><proto name="frame">'+field('frame.time_epoch',ts)+field('frame.number',ts)+field('frame.len',100)+field('frame.cap_len',100)+'</proto><proto name="ip">'+field('ip.src',src)+field('ip.dst',dst)+'</proto><proto name="tcp">'+field('tcp.stream',stream)+field('tcp.srcport',port)+field('tcp.dstport',dest)+'</proto>'+extra+'</packet>'


def run(*packets):
    records=[];parse(io.BytesIO(('<pdml>'+''.join(packets)+'</pdml>').encode()),records.append)
    return records


class ParserTests(unittest.TestCase):
    def test_encrypted_metadata(self):
        rows=run(packet('10','<proto name="tls">'+field('tls.handshake.extensions_server_name','a.example.test')+'</proto>'))
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['domain_source'],'SNI')
        self.assertEqual(rows[0]['state'],'encrypted_or_unknown')

    def test_http1_body_and_idempotency(self):
        data='<proto name="http">'+field('http.request.method','POST')+field('http.request.uri','/x')+field('http.content_length','3')+field('http.file_data','', '00ff61')+'</proto>'
        a=run(packet('10',data));b=run(packet('10',data))
        self.assertEqual(a,b);self.assertEqual(a[1]['body'],b'\x00\xffa');self.assertEqual(a[1]['state'],'complete')

    def test_http2_interleaving_response_not_request(self):
        def h2(sid,method='',data='',end=False,status=''):
            return '<proto name="http2"><field name="http2.stream">'+field('http2.streamid',sid)+field('http2.headers.method',method)+field('http2.headers.path','/s'+str(sid))+field('http2.headers.status',status)+field('http2.flags.end_stream',int(end))+field('http2.data.data','',data)+'</field></proto>'
        rows=run(packet('1',h2(1,'POST')),packet('2',h2(3,'GET',end=True)),packet('3',h2(1,data='6162',end=True)),packet('4',h2(1,data='726573706f6e7365',end=True,status='200'),src='192.0.2.20',dst='192.0.2.10',port='443',dest='50000'))
        requests=[r for r in rows if r['kind']=='http']
        self.assertEqual([r['body'] for r in requests],[b'ab',b''])
        self.assertEqual(requests[0]['details']['response_status'],'200')
        self.assertTrue(all(r['state']=='complete' for r in requests))

    def test_tshark_boolean_flags(self):
        for flag,state in [('True','complete'),('False','partial')]:
            extra='<proto name="http2">'+field('http2.streamid','1')+field('http2.headers.method','GET')+field('http2.flags.end_stream',flag)+'</proto>'
            rows=run(packet('1',extra+field('tcp.flags.syn','True')))
            self.assertEqual(rows[1]['state'],state)
            self.assertTrue(rows[0]['details']['syn_seen'])

    def test_missing_end_stream_is_partial(self):
        rows=run(packet('1','<proto name="http2">'+field('http2.streamid','1')+field('http2.headers.method','POST')+'</proto>'))
        self.assertEqual(rows[1]['state'],'partial')

    def test_packet_loss_downgrades_complete(self):
        extra='<proto name="http">'+field('http.request.method','GET')+field('http.request.uri','/')+'</proto>'+field('tcp.analysis.lost_segment','1')
        self.assertEqual(run(packet('1',extra))[1]['state'],'partial')

    def test_no_body_truncation_disguised_as_complete(self):
        rows=[]
        source='<pdml>'+packet('1','<proto name="http">'+field('http.request.method','POST')+field('http.content_length','3')+field('http.file_data','','616263')+'</proto>')+'</pdml>'
        parse(io.BytesIO(source.encode()),rows.append,max_body=2)
        self.assertEqual(rows[1]['body'],b'');self.assertEqual(rows[1]['state'],'partial')
        self.assertEqual(rows[1]['details']['body_omitted'],'parser_body_limit')

if __name__=='__main__': unittest.main()
