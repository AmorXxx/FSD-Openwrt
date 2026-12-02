"""Conservative streaming PDML parser. Unknown/incomplete is never reported complete."""
import hashlib
import ipaddress
import json
from decimal import Decimal
import xml.etree.ElementTree as ET


def values(node, name, raw=False):
    return [f.get('value' if raw else 'show','') for f in node.iter('field') if f.get('name')==name]


def one(node, name, default=''):
    return next(iter(values(node,name)),default)


def number(node, name, default=0):
    flag=one(node,name).lower()
    if flag in ('true','false'): return int(flag=='true')
    try: return int(one(node,name,str(default)),0)
    except ValueError:
        try: return int(one(node,name,str(default)))
        except ValueError: return default


def binary(node, name):
    return b''.join(bytes.fromhex(v) for v in values(node,name,True) if v)


def digest(*parts):
    return hashlib.sha256(json.dumps(parts,separators=(',',':')).encode()).hexdigest()


def packets(stream):
    context=ET.iterparse(stream,events=('start','end'))
    _, root=next(context)
    for event,node in context:
        if event=='end' and node.tag=='packet':
            yield node
            root.clear()


class Parser:
    def __init__(self, emit, max_body=64*1024*1024, max_connections=100000):
        self.emit=emit
        self.max_body,self.max_connections=max_body,max_connections
        self.connections={}
        self.dns={}
        self.frames=0
        self.body_memory=0
        self.body_budget=max_body
        self.request_count=0

    def packet(self,p):
        self.frames+=1
        timestamp=one(p,'frame.time_epoch')
        if not timestamp: return
        src=one(p,'ip.src') or one(p,'ipv6.src')
        dst=one(p,'ip.dst') or one(p,'ipv6.dst')
        if not src or not dst: return
        epoch=Decimal(timestamp)
        # DNS answers are only correlated for the requesting client, within TTL.
        if number(p,'dns.flags.response',-1)==1:
            name=one(p,'dns.qry.name')
            ttl=min([int(x) for x in values(p,'dns.resp.ttl') if x.isdigit()] or [0])
            for address in values(p,'dns.a')+values(p,'dns.aaaa'):
                self.dns[(dst,address)]=(name,epoch+ttl)
        tcp=one(p,'tcp.stream')
        udp=one(p,'udp.stream')
        transport='TCP' if tcp else ('UDP' if udp else 'IP')
        # tshark stream numbers are scoped only to this parse, never used as DB IDs.
        sport=number(p,'tcp.srcport') or number(p,'udp.srcport')
        dport=number(p,'tcp.dstport') or number(p,'udp.dstport')
        key=(transport,tcp or udp or tuple(sorted((src,dst))))
        if key not in self.connections:
            if len(self.connections)>=self.max_connections: raise ValueError('connection_limit')
            endpoint=(src,sport,dst,dport)
            cid=digest('connection',timestamp,endpoint,transport)
            self.connections[key]={'identity_key':cid,'kind':'connection','time_epoch':timestamp,
                'source_ip':src,'source_port':sport,'destination_ip':dst,'destination_port':dport,
                'protocol':transport,'domain':'','domain_source':'unknown','state':'encrypted_or_unknown',
                'details':{'first_epoch':timestamp,'last_epoch':timestamp,'up_bytes':0,'down_bytes':0,
                    'packets':0,'retransmissions':0,'resets':0,'truncated_packets':0,'tcp_gaps':0,
                    'endpoint_orientation':'first_observed','syn_seen':False,'client_hello_seen':False,'http_requests':0},'_h2':{},'_h1':{}}
        c=self.connections[key]; d=c['details']; d['last_epoch']=timestamp
        up=src==c['source_ip'] and sport==c['source_port']
        d['up_bytes' if up else 'down_bytes']+=number(p,'frame.len')
        d['packets']+=1
        for proto in p.findall('proto'):
            if proto.get('name')=='dns': self.dns_message(proto,c,timestamp)
        if one(p,'icmp.type'): d['icmp_type']=one(p,'icmp.type')
        if one(p,'icmpv6.type'): d['icmpv6_type']=one(p,'icmpv6.type')
        if one(p,'quic.version'): d['quic_version']=one(p,'quic.version')
        d['resets']+=number(p,'tcp.flags.reset')
        d['syn_seen']|=number(p,'tcp.flags.syn')==1 and number(p,'tcp.flags.ack')==0
        d['truncated_packets']+=int(number(p,'frame.cap_len')<number(p,'frame.len'))
        d['retransmissions']+=int(bool(values(p,'tcp.analysis.retransmission')))
        d['tcp_gaps']+=int(bool(values(p,'tcp.analysis.lost_segment')))
        sni=one(p,'tls.handshake.extensions_server_name')
        if sni: c['domain'],c['domain_source']=sni,'SNI';d['client_hello_seen']=True
        alpn=values(p,'tls.handshake.extensions_alpn_str')
        if alpn: d['alpn']=list(dict.fromkeys(d.get('alpn',[])+alpn))
        if not c['domain']:
            dns=self.dns.get((c['source_ip'],c['destination_ip']))
            if dns and epoch<=dns[1]: c['domain'],c['domain_source']=dns[0],'DNS_association'
        d['tls_seen']=d.get('tls_seen',False) or any(n.get('name')=='tls' for n in p.findall('proto'))
        for proto in p.findall('proto'):
            if proto.get('name')=='http': self.http1(proto,c,p,src,sport,dst,dport,timestamp)
            if proto.get('name')=='http2':
                # One HTTP/2 protocol element can contain several independent frames.
                frames=[n for n in proto if n.get('name')=='http2.stream'] or [proto]
                for frame in frames: self.http2(frame,c,p,src,sport,dst,dport,timestamp)

    def dns_message(self,n,c,timestamp):
        names=values(n,'dns.qry.name')
        if not names: return  # Port 53 alone is not evidence of DNS.
        d=c['details']
        c['protocol']='DNS/'+('TCP' if c['protocol'].endswith('TCP') else 'UDP')
        c['domain_source']='DNS'
        c['state']='dns_observed'
        d['dns_names']=list(dict.fromkeys(d.get('dns_names',[])+names))[:32]
        c['domain']=names[0]
        types={1:'A',28:'AAAA',5:'CNAME',15:'MX',16:'TXT',2:'NS',6:'SOA',12:'PTR',33:'SRV',65:'HTTPS',64:'SVCB'}
        qtypes=[types.get(int(t),t) if t.isdigit() else t for t in values(n,'dns.qry.type')]
        response=number(n,'dns.flags.response',-1)==1
        rcode=number(n,'dns.flags.rcode',-1) if response else None
        answers=values(n,'dns.a')+values(n,'dns.aaaa')+values(n,'dns.cname')
        message={'time_epoch':timestamp,'id':one(n,'dns.id'),'response':response,
            'names':names[:32],'types':qtypes[:32],'rcode':rcode,'answers':answers[:32],
            'truncated':number(n,'dns.flags.truncated')==1}
        messages=d.setdefault('dns_messages',[])
        if len(messages)<64: messages.append(message)
        else: d['dns_messages_omitted']=d.get('dns_messages_omitted',0)+1
        d['dns_queries' if not response else 'dns_responses']=d.get('dns_queries' if not response else 'dns_responses',0)+1
        c['method']='DNS'
        # Summary is explicitly the last observed DNS message, not an assumed pair.
        result=({0:'NOERROR',1:'FORMERR',2:'SERVFAIL',3:'NXDOMAIN',4:'NOTIMP',5:'REFUSED'}.get(rcode,'RCODE '+str(rcode)) if response else '查询（此包无响应）')
        c['path']=' / '.join(qtypes[:4])+' · '+result+(' · '+', '.join(answers[:4]) if answers else '')
        if message['truncated']: c['path']+=' · TC 截断'

    def request(self,c,src,sport,dst,dport,timestamp,method,path,domain,protocol,tag):
        self.request_count+=1
        if self.request_count>100000: raise ValueError('request_limit')
        c['state']='application_observed';c['details']['http_requests']+=1
        return {'identity_key':digest('http',c['identity_key'],tag,timestamp), 'kind':'http',
            'time_epoch':timestamp,'source_ip':src,'source_port':sport,'destination_ip':dst,'destination_port':dport,
            'domain':domain or c['domain'],'domain_source':'HTTP' if domain else c['domain_source'],
            'protocol':protocol,'method':method[:32],'path':path,
            'state':'partial','body':b'',
            'details':{'connection_key':c['identity_key'],'body_bytes':0,'body_complete':False,
                'tls_decrypted':c['details'].get('tls_seen',False),'stream':tag}}

    def append(self,r,data):
        r['details']['body_bytes']+=len(data)
        if len(r['body'])+len(data)>self.max_body or self.body_memory+len(data)>self.body_budget:
            # Do not store a truncated body pretending it is complete.
            self.body_memory-=len(r['body']);r['body']=b'';r['details']['body_omitted']='parser_body_limit'
        elif 'body_omitted' not in r['details']: r['body']+=data;self.body_memory+=len(data)

    def http1(self,n,c,p,src,sport,dst,dport,ts):
        method=one(n,'http.request.method')
        if method:
            r=self.request(c,src,sport,dst,dport,ts,method,one(n,'http.request.uri'),one(n,'http.host'),'HTTP/1.1',one(p,'frame.number'))
            self.append(r,binary(n,'http.file_data'))
            length=one(n,'http.content_length')
            transfer=one(n,'http.transfer_encoding')
            complete=(length.isdigit() and int(length)==r['details']['body_bytes']) or (not length and not transfer)
            if transfer.lower()=='chunked': complete=bool(values(n,'http.chunk_size')) and values(n,'http.chunk_size')[-1]=='0'
            r['details']['body_complete']=complete and 'body_omitted' not in r['details']
            r['state']='complete' if r['details']['body_complete'] else 'partial'
            r['details']['content_type']=one(n,'http.content_type')
            c['_h1'][one(p,'frame.number')]=r
        response_to=one(n,'http.request_in')
        if response_to in c['_h1']: c['_h1'][response_to]['details']['response_status']=one(n,'http.response.code')

    def http2(self,n,c,p,src,sport,dst,dport,ts):
        sid=one(n,'http2.streamid')
        if not sid or sid=='0': return
        headers={}
        for f in n.iter('field'):
            if f.get('name')=='http2.header':
                name=one(f,'http2.header.name');value=one(f,'http2.header.value')
                if name: headers[name]=value
        # Some versions expose decoded pseudo headers directly.
        method=headers.get(':method') or one(n,'http2.headers.method')
        if method and sid not in c['_h2']:
            c['_h2'][sid]=self.request(c,src,sport,dst,dport,ts,method,
                headers.get(':path') or one(n,'http2.headers.path'),headers.get(':authority') or one(n,'http2.headers.authority'),'HTTP/2',sid)
        r=c['_h2'].get(sid)
        if not r: return
        if headers.get(':status') or one(n,'http2.headers.status'):
            r['details']['response_status']=headers.get(':status') or one(n,'http2.headers.status')
        # Never mix response DATA with request DATA.
        if src==r['source_ip'] and sport==r['source_port']:
            self.append(r,binary(n,'http2.data.data'))
            if number(n,'http2.flags.end_stream')==1:
                r['details']['body_complete']='body_omitted' not in r['details']
                r['state']='complete' if r['details']['body_complete'] else 'partial'
            if ':method' in headers: r['details']['content_type']=headers.get('content-type','')
        if number(n,'http2.type',-1)==3: r['details']['reset']=True

    def finish(self):
        for c in self.connections.values():
            h1,h2=c.pop('_h1'),c.pop('_h2')
            bad=c['details']['truncated_packets'] or c['details']['tcp_gaps']
            if not c['details']['syn_seen'] and c['protocol'] in ('TCP','DNS/TCP'): c['details']['capture_started_midstream']=True
            self.emit(c)
            for r in list(h1.values())+list(h2.values()):
                if bad:
                    r['state']='partial';r['details']['body_complete']=False
                    r['details']['capture_gaps']=True
                self.emit(r)


def parse(stream, emit, **limits):
    parser=Parser(emit,**limits)
    for p in packets(stream): parser.packet(p)
    parser.finish()
    return parser.frames
