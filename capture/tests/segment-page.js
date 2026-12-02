const fs=require('fs'),vm=require('vm'),assert=require('assert');
function E(tag,attrs={},children=[]){if(typeof attrs==='string'||Array.isArray(attrs)){children=attrs;attrs={};}return {tag,attrs,children,value:attrs.value||'',style:{},classList:{toggle(){}},setAttribute(){},addEventListener(){},querySelector(){return {};}};}
function all(n){return n&&typeof n==='object'?[n,...(Array.isArray(n.children)?n.children:[n.children]).flatMap(all)]:[];}
(async()=>{
 let payload,poll,state={settings:{segment_mb:7,devices:['192.0.2.10'],enabled:true},interfaces:['br-lan']};
 const ctx={E,document:{createTextNode:String},L:{hasViewPermission:()=>true,resource:s=>s},view:{extend:o=>o},poll:{add:f=>poll=f},ui:{createHandlerFn:(_,f)=>f},rpc:{declare:({method})=>async s=>{if(method==='save')payload=JSON.parse(s);return method==='status'?state:{};}}};
 const source=fs.readFileSync(__dirname+'/../files/luci/overview.js','utf8');const page=vm.runInNewContext('(function(){'+source+'})()',ctx);const root=page.render(state),nodes=all(root),size=nodes.find(n=>n.attrs.type==='number'&&n.attrs.max==='64'),age=nodes.find(n=>n.attrs.type==='number'&&n.attrs.max==='3600'),save=nodes.find(n=>n.tag==='button'&&n.children==='保存并应用');
 assert.equal(age.value,60);age.value='30';assert.equal(size.value,7);size.value='12';await poll();assert.equal(size.value,'12');await save.attrs.click();assert.equal(payload.segment_mb,12);assert.equal(payload.segment_seconds,30);age.value='0';await save.attrs.click();assert.equal(payload.segment_seconds,0);
 for(const invalid of ['0','65','1.5','']){payload=null;size.value=invalid;await save.attrs.click();assert.equal(payload,null);}
 console.log('PASS: configurable segment size, draft preservation and invalid-size rejection');
})().catch(e=>{console.error(e);process.exit(1)});
