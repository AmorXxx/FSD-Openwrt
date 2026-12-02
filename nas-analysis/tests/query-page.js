const fs=require('fs'),vm=require('vm'),assert=require('assert');
const elements={};
function element(tag){return {tag,value:'',hidden:false,disabled:false,children:[],textContent:'',append(n){this.children.push(n)},replaceChildren(...n){this.children=n},scrollIntoView(){},click(){},set innerHTML(v){throw Error('unsafe HTML rendering')}};}
for(const id of ['account','password-form','login-title','username','password','confirm-password','setup-token','confirm-label','login-help','show-password','old-password','new-password','new-confirm','token','main','login','rows','detail-data','connect','logout','filters','prev','next','page','status','message','detail','download'])elements[id]=element('div');
let requests=[],logged=false;
const response={rows:[{id:1,origin:'pcap',kind:'http',time_epoch:1,source_ip:'192.0.2.1',domain:'<img src=x onerror=alert(1)>',path:'/x',state:'complete'}],has_more:false};
const ctx={document:{getElementById:id=>elements[id],createElement:element},URLSearchParams,URL,Date,JSON,Number,String,Promise,setTimeout,FormData:class{*[Symbol.iterator](){yield ['kind','http']}},fetch:async(path,opts)=>{requests.push([path,opts]);if(path==='api/auth/login')logged=true;if(path==='api/auth/logout')logged=false;return {ok:true,json:async()=>path==='api/auth/status'?{configured:true,authenticated:logged}:path.includes('status')?{workers:[]}:path.includes('detail')?{body_preview:'<script>alert(1)</script>',stored_body_bytes:0}:response}},console};
(async()=>{
 vm.runInNewContext(fs.readFileSync(__dirname+'/../web/app.js','utf8'),ctx);
 await new Promise(r=>setTimeout(r,0));elements.password.value='password-test';await elements.login.onsubmit({preventDefault(){}});await new Promise(r=>setTimeout(r,0));
 assert.equal(elements.token.value,'');assert.equal(elements.main.hidden,false);
 assert.equal(elements.rows.children.length,1);
 assert(requests.every(([path,opts])=>!path.includes('password-test')&&opts.credentials==='same-origin'));assert.equal(elements.password.value,'');
 assert(elements.rows.children[0].children[3].textContent.includes('<img'));
 await elements.rows.children[0].children[5].children[0].onclick();await new Promise(r=>setTimeout(r,0));
 assert(elements['detail-data'].textContent.includes('<script>'));
 response.rows=[{id:2,origin:'pcap',kind:'dns',time_epoch:2,domain:'example.test',domain_source:'DNS',method:'DNS',path:'AAAA · NXDOMAIN',state:'dns_observed'}];await vm.runInNewContext('refresh()',ctx);
 assert.equal(elements.rows.children[0].children[1].textContent,'pcap / dns');assert.equal(elements.rows.children[0].children[5].children[0].textContent,'已识别 DNS');assert(elements.rows.children[0].children[4].textContent.includes('NXDOMAIN'));
 await elements.logout.onclick();assert.equal(elements.main.hidden,true);assert.equal(elements.rows.children.length,0);assert.equal(elements['detail-data'].textContent,'');
 console.log('PASS: query authentication, safe untrusted text rendering, details and logout clearing');
})().catch(e=>{console.error(e);process.exit(1)});
