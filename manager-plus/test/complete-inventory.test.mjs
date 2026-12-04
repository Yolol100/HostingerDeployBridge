import test from 'node:test';
import assert from 'node:assert/strict';
import {HostingerProvider} from '../src/provider.mjs';
import {handler,TOOLS} from '../src/server.mjs';
const actor={subject:'fixture-owner',scopes:new Set(['hosting:read'])};
const row=(order,i,extra={})=>({order_id:order,domain:'site-'+String(i).padStart(4,'0')+'.example.test',username:'fixture',root_directory:'/home/fixture/domains/site-'+i+'/public_html',is_enabled:true,website_type:'wordpress',...extra});
function fixture(n=224){
 const orders=[101,102,103,104,105,106,107],records=Array.from({length:n},(_,i)=>row(orders[i%orders.length],i));
 records[n-1]={...records[n-1],website_type:'horizons',username:null,root_directory:null};
 const requests=[];
 const provider=new HostingerProvider({token:'synthetic-only-token',orders,request:async(url,options)=>{
  const u=new URL(url);assert.equal(u.hostname,'developers.hostinger.com');assert.equal(u.pathname,'/api/hosting/v1/websites');assert.equal(options.method,'GET');
  const order=Number(u.searchParams.get('order_id')),page=Number(u.searchParams.get('page')),limit=Number(u.searchParams.get('per_page'));assert.ok(orders.includes(order));requests.push(order);
  const items=records.filter(x=>x.order_id===order);
  return {data:items.slice((page-1)*limit,page*limit),meta:{total:items.length,current_page:page}};
 }});
 return {provider,records,requests,call:handler({provider,storage:{},policies:new Map()})};
}
test('all approved orders and 224 inventory sites fit on one default page; unsupported platforms remain inventory only',async()=>{
 const {call,provider,records,requests}=fixture();
 const result=await call('list_websites',{},actor);
 assert.equal(result.total,224);assert.equal(result.matches.length,224);assert.equal(result.truncated,false);assert.deepEqual([...new Set(requests)],[101,102,103,104,105,106,107]);
 assert.equal(result.matches.at(-1).environment,'inventory_only');assert.equal(result.matches.at(-1).provider_read_available,false);
 assert.equal((await provider.websites()).length,223);
 await assert.rejects(provider.resolve(records.at(-1).domain),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
 assert.equal((await provider.resolve(records[0].domain)).order,101);
 assert.equal((await call('list_websites',{query:'SITE-0223'},actor)).total,1);
 assert.equal(TOOLS.find(t=>t.name==='list_websites').annotations.readOnlyHint,true);
});
test('bounded pagination is deterministic and never silently drops matches',async()=>{
 const {call}=fixture(301);
 const first=await call('list_websites',{},actor),second=await call('list_websites',{offset:first.next_offset},actor);
 assert.equal(first.total,301);assert.equal(first.matches.length,250);assert.equal(first.next_offset,250);assert.equal(second.matches.length,51);assert.equal(second.truncated,false);
 assert.equal(new Set([...first.matches,...second.matches].map(x=>x.site)).size,301);
 const small=await call('list_websites',{offset:2,limit:3},actor);
 assert.equal(small.matches.length,3);assert.equal(small.next_offset,5);
 for(const bad of [{offset:-1},{limit:0},{limit:251},{offset:1.5},{limit:'5'}])await assert.rejects(call('list_websites',bad,actor));
 await assert.rejects(call('list_websites',{}, {subject:'fixture',scopes:new Set()}),{code:'INSUFFICIENT_SCOPE'});
});
test('upstream order violations and duplicate domains fail closed for inventory-only entries',async()=>{
 const {provider,records}=fixture(14);
 records[0].order_id=999;
 const original=provider.request;
 provider.request=async(...args)=>{const response=await original(...args);if(response.data.length)response.data[0]={...response.data[0],order_id:999};return response;};
 await assert.rejects(provider.websites({includeInventoryOnly:true}),{code:'INVENTORY_SCOPE_MISMATCH'});
 const dup=fixture(14);dup.records[13].domain=dup.records[0].domain;
 await assert.rejects(dup.provider.websites({includeInventoryOnly:true}),{code:'AMBIGUOUS_SITE_INVENTORY'});
});
test('disabled website is listed without file access and cannot be resolved',async()=>{
 const {call,provider,records}=fixture(14);records[0].is_enabled=false;
 const r=await call('list_websites',{},actor);assert.equal(r.total,14);assert.equal(r.matches[0].enabled,false);assert.equal(r.matches[0].provider_read_available,false);
 await assert.rejects(provider.resolve(records[0].domain),{code:'SITE_NOT_FOUND_OR_AMBIGUOUS'});
});
