import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {HostingerProvider} from '../src/provider.mjs';
import {configure,handler,TOOLS} from '../src/server.mjs';
import {BRIDGE_TOOLS} from '../src/bridge-protocol.mjs';
const token='synthetic-provider-token', actor={subject:'123456789',scopes:new Set(['hosting:read'])};
const root=i=>'/home/fixture'+i+'/public_html';
const row=(i,order=1)=>({domain:'site-'+String(i).padStart(3,'0')+'.example.test',order_id:order,is_enabled:true,username:'fixture'+i,root_directory:root(i),website_type:'wordpress'});
const population=()=>Array.from({length:222},(_,i)=>row(i+1,1+i%7));
const agency=(id,domains=[])=>({id,order_id:8,platform:'h5g',state:'active',details:{type:'wordpress',domains:domains.map(fqdn=>({fqdn}))}});
function fixture(web=population(),ag=[]){
 const calls=[];let current=web,other=ag;
 const provider=new HostingerProvider({token,inventoryScope:'all-accessible',request:async(raw,opts)=>{
  const u=new URL(raw);calls.push({path:u.pathname,query:Object.fromEntries(u.searchParams),method:opts.method});
  assert.equal(u.origin,'https://developers.hostinger.com');assert.equal(opts.method,'GET');assert.equal(opts.headers.Authorization,'Bearer '+token);
  assert.equal(u.searchParams.has('order_id'),false);
  if(u.pathname.endsWith('/subdomains'))return [{domain:'stage.site-001.example.test',root_directory:root(1)+'/stage'}];
  const rows=u.pathname.includes('/agency-hosting/')?other:current,p=Number(u.searchParams.get('page'));
  return {data:rows.slice((p-1)*100,p*100),meta:{total:rows.length,current_page:p}};
 }});
 return {provider,calls,setWeb:v=>current=v,setAgency:v=>other=v,invoke:handler({provider,storage:{},policies:new Map()})};
}
test('all accessible inventory traverses 222 websites, seven orders and both API families',async()=>{
 const f=fixture();const all=await f.provider.inventory();
 assert.equal(all.length,222);assert.equal(new Set(all.map(x=>x.order)).size,7);
 assert.deepEqual(f.calls.map(x=>x.query.page),['1','2','3','1']);assert.ok(f.calls.every(x=>x.method==='GET'));
});
test('MCP pagination exposes all 222 without truncating or leaking account/root/token',async()=>{
 const f=fixture(),seen=[];let cursor=null,pages=0;
 do{const result=await f.invoke('list_websites',cursor?{cursor}:{},actor);assert.equal(result.total,222);assert.ok(result.matches.length<=100);assert.equal(result.truncated,Boolean(result.next_cursor));seen.push(...result.matches);cursor=result.next_cursor;pages++;assert.ok(pages<=3);}while(cursor);
 assert.equal(pages,3);assert.equal(seen.length,222);assert.equal(new Set(seen.map(x=>x.site)).size,222);assert.equal(new Set(seen.map(x=>x.hosting_order)).size,7);
 for(const r of seen){assert.equal(Object.hasOwn(r,'account'),false);assert.equal(Object.hasOwn(r,'root'),false);assert.equal(Object.hasOwn(r,'token'),false);}
 assert.equal(JSON.stringify(seen).includes('synthetic-provider-token'),false);
});
test('fresh inventory includes future order; stale pagination cannot silently omit or duplicate',async()=>{
 const f=fixture();const old=await f.invoke('list_websites',{},actor);f.setWeb([...population(),row(223,9)]);
 await assert.rejects(f.invoke('list_websites',{cursor:old.next_cursor},actor),{code:'INVENTORY_CHANGED_RESTART'});
 const all=await f.provider.inventory();assert.equal(all.length,223);assert.ok(all.some(w=>w.order===9));
 const found=await f.invoke('list_websites',{query:'site-223',limit:1},actor);assert.equal(found.total,1);assert.equal(found.matches[0].hosting_order,9);
});
test('non-filesystem, suspended and Agency websites remain visible as metadata',async()=>{
 const web=[row(1),{...row(2),is_enabled:false},{...row(3),website_type:'horizons',username:null,root_directory:null},{...row(4),root_directory:'/unverified/path'}];
 const f=fixture(web,[agency('fixture-uid',['agency.example.test','alias.example.test']),agency('empty-domain')]);
 const r=await f.invoke('list_websites',{},actor);assert.equal(r.total,6);assert.equal(r.matches.filter(w=>w.file_read_candidate).length,1);
 assert.equal(r.matches.filter(w=>w.provider_source==='agency').length,2);
 const q=await f.invoke('list_websites',{query:'alias'},actor);assert.equal(q.total,1);
 for(const name of ['site-002.example.test','site-003.example.test','site-004.example.test','agency.example.test'])await assert.rejects(f.provider.resolve(name),{code:'UNVERIFIED_PROVIDER_ROOT'});
});
test('exact current target, explicit subdomain proof and no off-inventory file resolution',async()=>{
 const child={...row(1),domain:'stage.site-001.example.test',parent_domain:row(1).domain,root_directory:root(1)+'/stage'};
 const f=fixture([row(1),row(2,2),child]);
 assert.equal((await f.provider.resolve(row(2).domain)).order,2);assert.equal((await f.provider.resolve(child.domain)).relativeRoot,'stage');
 await assert.rejects(f.provider.resolve('outside.example.test'),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
 f.setWeb([row(1),{...child,order_id:2}]);await assert.rejects(f.provider.resolve(child.domain),{code:'SUBDOMAIN_SCOPE_MISMATCH'});
 f.setWeb([row(1),{...child,root_directory:root(1)+'/wrong'}]);await assert.rejects(f.provider.resolve(child.domain),{code:'SUBDOMAIN_ROOT_NOT_ISOLATED'});
 await assert.rejects(f.provider.call('/websites',{},'DELETE'),{code:'ACCOUNT_INVENTORY_READ_ONLY'});
});
test('incomplete, duplicated and malformed provider records fail closed',async()=>{
 for(const bad of [{data:[],meta:{total:2,current_page:1}},{data:[row(1),row(1)],meta:{total:2,current_page:1}},{data:[{...row(1),order_id:null}],meta:{total:1,current_page:1}},{data:[],meta:{total:5001,current_page:1}}]){
  const p=new HostingerProvider({token,inventoryScope:'all-accessible',request:async raw=>new URL(raw).pathname.includes('/agency-hosting/')?{data:[],meta:{total:0,current_page:1}}:bad});await assert.rejects(p.inventory());
 }
 const f=fixture([row(1)],[agency('dup'),agency('dup')]);await assert.rejects(f.provider.inventory(),{code:'AMBIGUOUS_SITE_INVENTORY'});
});
test('cursor and page bounds are enforced and read scope required',async()=>{
 const f=fixture();
 for(const args of [{limit:0},{limit:101},{cursor:'bad'},{query:'x'.repeat(151)},{order_id:1}])await assert.rejects(f.invoke('list_websites',args,actor));
 await assert.rejects(f.invoke('list_websites',{}, {scopes:new Set(['sites:read'])}),{code:'INSUFFICIENT_SCOPE'});
});
test('explicit opt-in only in read-only bridge, no mixed order policy or write tools',()=>{
 const {publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});const env={HMP_PUBLIC_URL:'https://backend.example.test',HMP_AUTH_MODE:'central-gateway-read-only',HMP_GATEWAY_ORIGIN:'https://gateway.example.test',HMP_BRIDGE_SUBJECT:'123456789',HMP_BRIDGE_KEY_ID:'fixture-key',HMP_BRIDGE_PUBLIC_JWK:JSON.stringify(publicKey.export({format:'jwk'})),HMP_HOSTINGER_API_TOKEN:token};
 assert.throws(()=>configure(env),{code:'INVALID_ORDER_SCOPE'});
 assert.deepEqual(configure({...env,HMP_ALLOWED_ORDERS:'[1]'}).toolCatalog.map(t=>t.name),BRIDGE_TOOLS);
 const wide={...env,HMP_INVENTORY_SCOPE:'all-accessible'};
 assert.deepEqual(configure(wide).toolCatalog.map(t=>t.name),BRIDGE_TOOLS);
 assert.throws(()=>configure({...wide,HMP_ALLOWED_ORDERS:'[1]'}),{code:'INVALID_ORDER_SCOPE'});
 assert.throws(()=>configure({...wide,HMP_ENABLE_LOCAL_WRITES:'true'}),{code:'CENTRAL_MODE_READ_ONLY'});
 assert.throws(()=>configure({...wide,HMP_AUTH_MODE:'standalone',HMP_OAUTH_ISSUER:'https://issuer.example.test',HMP_OAUTH_JWKS_URL:'https://issuer.example.test/jwks',HMP_ALLOWED_SUBJECTS:'["123456789"]'}),{code:'ACCOUNT_INVENTORY_REQUIRES_READ_ONLY_BRIDGE'});
 assert.throws(()=>new HostingerProvider({token,inventoryScope:'typo'}),{code:'INVALID_INVENTORY_SCOPE'});
 assert.ok(TOOLS.find(t=>t.name==='list_websites').inputSchema.properties.cursor);
});
test('legacy explicit-order inventory remains constrained',async()=>{
 const calls=[];const p=new HostingerProvider({token,orders:[1],request:async raw=>{const u=new URL(raw);calls.push(u);return {data:[row(1)],meta:{total:1,current_page:1}};}});
 assert.equal((await p.inventory()).length,1);assert.equal(calls.length,1);assert.equal(calls[0].searchParams.get('order_id'),'1');assert.ok(!calls[0].pathname.includes('agency-hosting'));
});
