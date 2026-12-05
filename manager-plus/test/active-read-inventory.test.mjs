import test from 'node:test';
import assert from 'node:assert/strict';
import {ActiveReadProvider,HostingerProvider} from '../src/provider.mjs';
import {handler,ownerActiveReadScope} from '../src/server.mjs';
const actor={subject:'fixture-owner',scopes:new Set(['hosting:read'])};
const row=(order,i,extra={})=>({order_id:order,domain:'site-'+String(i).padStart(6,'0')+'.example.test',username:'fixture',root_directory:'/home/fixture/domains/site-'+i+'/public_html',is_enabled:true,website_type:'wordpress',...extra});
function fixture(n=224){
 const orders=[{id:101,status:'active'},{id:102,status:'active'},{id:103,status:'expired'}];
 const records=Array.from({length:n},(_,i)=>row(i%2?101:102,i));
 records[n-1]={...records[n-1],website_type:'horizons',username:null,root_directory:null};
 records.push(row(103,n));
 const requests=[];
 const options={token:'synthetic-only-token',orders:[101],request:async(url,options)=>{
  const u=new URL(url);assert.equal(u.hostname,'developers.hostinger.com');assert.equal(options.method,'GET');
  const page=Number(u.searchParams.get('page')),limit=Number(u.searchParams.get('per_page'));
  const route=u.pathname.split('/').at(-1);requests.push({route,page});
  let items=route==='orders'?orders:records;
  if(u.searchParams.has('order_id'))items=items.filter(x=>x.order_id===Number(u.searchParams.get('order_id')));
  return {data:items.slice((page-1)*limit,page*limit),meta:{total:items.length,current_page:page}};
 }};
 const provider=new ActiveReadProvider(options),configuredProvider=new HostingerProvider(options);
 return {orders,records,requests,provider,configuredProvider,call:handler({provider,storage:{},policies:new Map()})};
}
test('automatic active inventory remains token-bound, paginated, and read-only',async()=>{
 const {provider,configuredProvider,call,orders,records,requests}=fixture();
 const list=await call('list_websites',{},actor);
 assert.equal(list.total,224);assert.equal(list.matches.length,224);assert.equal(list.truncated,false);
 assert.equal(list.matches.at(-1).environment,'inventory_only');assert.equal(list.matches.at(-1).provider_read_available,false);
 assert.deepEqual(requests.map(x=>x.route+':'+x.page),['orders:1','websites:1','websites:2','websites:3']);
 assert.equal((await provider.resolve(records[0].domain)).order,102);
 await assert.rejects(configuredProvider.resolve(records[0].domain),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
 await assert.rejects(provider.resolve(records.at(-1).domain),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
 await assert.rejects(provider.resolve(records.at(-2).domain),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
 await assert.rejects(provider.call('/accounts/fixture/cache',{},'DELETE'),{code:'READ_ONLY_PROVIDER'});
 orders.push({id:104,status:'active'});records.push(row(104,999999));
 assert.equal((await call('list_websites',{},actor)).total,225);
 assert.equal((await provider.resolve('site-999999.example.test')).order,104);
});
test('multiple account pages and more than 250 sites have no fixed business cap',async()=>{
 const {call,orders,records}=fixture(350);
 for(let i=0;i<110;i++)orders.push({id:1000+i,status:'active'});
 records.push(row(1109,999998));
 const a=await call('list_websites',{},actor),b=await call('list_websites',{offset:a.next_offset},actor);
 assert.equal(a.total,351);assert.equal(a.matches.length,250);assert.equal(b.matches.length,101);assert.equal(b.truncated,false);
 assert.equal(new Set([...a.matches,...b.matches].map(x=>x.site)).size,351);
 assert.equal((await call('list_websites',{offset:100001},actor)).matches.length,0);
});
test('unrecognized orders, duplicates, and invalid pagination fail closed',async()=>{
 const a=fixture(10);a.records.push(row(999,900));
 await assert.rejects(a.provider.websites({includeInventoryOnly:true}),{code:'INVENTORY_SCOPE_MISMATCH'});
 const b=fixture(10);b.records[1].domain=b.records[0].domain;
 await assert.rejects(b.provider.websites({includeInventoryOnly:true}),{code:'AMBIGUOUS_SITE_INVENTORY'});
 const c=fixture(10);c.orders.push({...c.orders[0]});
 await assert.rejects(c.provider.websites(),{code:'INVALID_ACTIVE_ORDER_INVENTORY'});
 const d=fixture(10);const request=d.provider.request;d.provider.request=async(...args)=>{const r=await request(...args);r.meta.current_page=999;return r;};
 await assert.rejects(d.provider.websites(),{code:'INVALID_ACTIVE_INVENTORY'});
 const e=fixture(10);for(const o of e.orders)o.status='expired';
 assert.deepEqual(await e.provider.websites(),[]);
});
test('deployment owner gate does not widen another instance or a multi-user configuration',()=>{
 const c={mode:'hostinger-oauth',publicUrl:'https://ambient-red-salmon-75.hostingersite.com',ownerCount:1};
 assert.equal(ownerActiveReadScope(c),true);
 assert.equal(ownerActiveReadScope({...c,override:'configured'}),false);
 assert.equal(ownerActiveReadScope({...c,ownerCount:2}),false);
 assert.equal(ownerActiveReadScope({...c,mode:'standalone'}),false);
 assert.equal(ownerActiveReadScope({...c,publicUrl:'https://other.example.test'}),false);
 assert.throws(()=>ownerActiveReadScope({...c,ownerCount:2,override:'all_active'}),{code:'ACTIVE_READ_SCOPE_NOT_AUTHORIZED'});
});

test('deduplicate corroborated provider rows only when filesystem and account agree',async()=>{
 const f=fixture(21); f.records.push({...f.records[0]});
 const r=await f.call('list_websites',{},actor);
 assert.equal(r.total,21);
 assert.deepEqual(r.summary,{hosting_packages:2,inventory_only:1,with_provider_file_mapping:20,by_type:{wordpress:20,horizons:1}});
 for(const alternate of [{username:'other'},{order_id:101},{website_type:'nodejs'},{root_directory:'/home/other/public_html'},{is_enabled:false}]){
  const g=fixture(21);g.records.push({...g.records[0],...alternate});
  await assert.rejects(g.provider.websites({includeInventoryOnly:true}),{code:'AMBIGUOUS_SITE_INVENTORY'});
 }
 const g=fixture(21);g.records.push({...g.records[20]});
 await assert.rejects(g.provider.websites({includeInventoryOnly:true}),{code:'AMBIGUOUS_SITE_INVENTORY'});
});
