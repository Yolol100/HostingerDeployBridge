import test from 'node:test';
import assert from 'node:assert/strict';
import {cacheSequence,identifyCache,exactWordPressInstall} from '../src/cache-plan.mjs';
import {ActiveReadProvider} from '../src/provider.mjs';
import {GateError} from '../src/security.mjs';
const site='test.example.test', account='qa', rec={domain:site,parent:'example.test',relativeRoot:'test',account,type:'wordpress'};
const install={id:'1234',username:account,domain:site,directory:'',url:'https://'+site+'/',is_valid:true};
const p=(name,status='active')=>({name,status});
test('require exact website, account and WordPress root; no substring or subdirectory fallback',()=>{
 assert.equal(exactWordPressInstall([{...install,domain:'near-'+site},install],site,account),'1234');
 for(const v of [[],[install,install],[{...install,directory:'staging'}],[{...install,is_valid:false}],[{...install,username:'other'}],[{...install,url:'https://other.test/'}],[{...install,url:'https://'+site+'/customer'}]])
  assert.throws(()=>exactWordPressInstall(v,site,account),{code:'WORDPRESS_INSTALLATION_NOT_VERIFIED'});
});
test('use active plugins, include unknown cache-category entries and builder themes',()=>{
 const rocket=p('wp-rocket'),unknown=p('unknown-cache');
 const s=identifyCache({plugins:[rocket,unknown,p('litespeed-cache','inactive'),p('elementor')],cacheCategory:[rocket,unknown],themes:[p('bricks')],server:{is_enabled:true},cdn:{is_enabled:true}});
 assert.deepEqual(s.cache_plugins.map(x=>x.id),['wp-rocket','unknown-cache']);
 assert.deepEqual(s.page_builders.map(x=>x.id),['elementor','bricks']);
 assert.deepEqual(cacheSequence(site,s,{stage:true,exactHostingTarget:true,available:['elementor_css','hostinger_server_and_optional_cdn']}).steps,[
  {id:'elementor_css',status:'available_for_exact_approval'},{id:'builder_bricks',status:'blocked_not_verified'},
  {id:'plugin_wp-rocket',status:'blocked_not_verified'},{id:'plugin_unknown-cache',status:'blocked_not_verified'},
  {id:'hostinger_server_and_optional_cdn',status:'available_for_exact_approval'}
 ]);
});
test('CDN-only when server disabled; never substitute parent or make a second CDN call',()=>{
 const s=identifyCache({plugins:[],cacheCategory:[],cdn:{is_enabled:true},server:{is_enabled:false}});
 assert.equal(s.plugin_inventory,'none_in_provider_inventory');
 assert.deepEqual(cacheSequence(site,s).steps,[{id:'hostinger_cdn_only',status:'blocked_not_verified'}]);
 assert.deepEqual(cacheSequence(site,s,{stage:true,exactHostingTarget:true,available:['hostinger_cdn_only']}).steps,[{id:'hostinger_cdn_only',status:'available_for_exact_approval'}]);
});
test('missing, conflicting, disabled and unrelated inventory remains distinguishable',()=>{
 for(const [plugins,cacheCategory] of [[[],null],[[p('wp-rocket')],[p('wp-rocket','inactive')]],[[p('wp-rocket','some_new_status')],[]]]){
  const s=identifyCache({plugins,cacheCategory,server:null,cdn:{error:'upstream'}});
  assert.equal(s.plugin_inventory,'unknown');
  assert.equal(s.cdn_cache,'unknown');
  assert.equal(cacheSequence(site,s).executed,false);
 }
});
test('provider calls exact domain only, uses verified software ID and performs no writes',async()=>{
 const called=[];
 const replies=[{is_enabled:false},{is_enabled:true},[install],[p('litespeed-cache'),p('elementor')],[p('litespeed-cache')],[]];
 const reader=new ActiveReadProvider({token:'t'.repeat(30),orders:[1],request:async(u,opts)=>{called.push([new URL(u),opts.method]);return replies.shift();}});
 const s=await reader.inspectCache(rec);
 assert.deepEqual(s.cache_plugins.map(x=>x.id),['litespeed-cache']);
 assert.equal(s.cdn_cache,'active');
 assert.equal(called.length,6);
 assert.ok(called.every(([,m])=>m==='GET'));
 assert.ok(called.slice(0,2).every(([u])=>u.pathname.includes('/websites/'+site+'/')));
 assert.equal(called[2][0].searchParams.get('domain'),site);
 assert.ok(called.slice(3).every(([u])=>u.pathname.includes('/wordpress/1234/')));
 assert.equal(called[4][0].searchParams.get('category'),'cache');
});
test('provider 404 leaves that layer unknown; a cooldown never raises a fresh request',async()=>{
 const seen=[];
 const reader=new ActiveReadProvider({token:'t'.repeat(30),orders:[1],request:async(u)=>{seen.push(u);if(u.includes(site+'/'))throw new GateError('UPSTREAM_HTTP_404');return [];}});
 const state=await reader.inspectCache(rec);
 assert.equal(state.server_cache,'unknown');assert.equal(state.plugin_inventory,'unknown');
 assert.equal(seen.length,3);
 assert.ok(seen.every(u=>!u.includes('/websites/example.test/')));
});
test('installed handler publishes detection and preserves the separate Elementor configuration',async()=>{
 const {handler,TOOLS}=await import('../src/server.mjs');
 const candidates=TOOLS.filter(x=>['clear_staging_cache','inspect_site_cache'].includes(x.name));
 assert.equal(candidates.length,2);
 assert.equal(candidates.find(x=>x.name==='inspect_site_cache').annotations.readOnlyHint,true);
 assert.equal(candidates.find(x=>x.name==='clear_staging_cache').annotations.readOnlyHint,false);
 const state=identifyCache({plugins:[p('elementor'),p('wp-rocket')],cacheCategory:[p('wp-rocket')],server:{is_enabled:false},cdn:{is_enabled:true}});
 const op=handler({provider:{resolve:async d=>{assert.equal(d,site);return rec;},inspectCache:async x=>{assert.equal(x,rec);return state;}},policies:new Map()});
 const out=await op('inspect_site_cache',{site},{scopes:new Set(['hosting:read'])});
 assert.equal(out.site,site);
 assert.equal(out.plan.executed,false);
 assert.deepEqual(out.plan.steps.map(x=>x.id),['elementor_css','plugin_wp-rocket','hostinger_cdn_only']);
 await assert.rejects(op('inspect_site_cache',{site,confirm_site:site},{scopes:new Set(['hosting:read'])}));
});
test('read-only plan marks approvals available only for existing exact scoped operations',async()=>{
 const {handler}=await import('../src/server.mjs');
 const read={scopes:new Set(['hosting:read'])},stage={scopes:new Set(['hosting:read','hosting:stage'])};
 const cdnOnly=identifyCache({plugins:[],cacheCategory:[],server:{is_enabled:false},cdn:{is_enabled:true}});
 const direct={...rec,parent:site,relativeRoot:'',order:1};
 const inv=x=>({resolve:async()=>x,inspectCache:async()=>cdnOnly});
 const make=(x,orders=[1])=>handler({provider:inv(x),policies:new Map(),cdnTargets:new Map([[site,1]]),cdnProvider:{orders,purgeCdn:async()=>assert.fail('inspection is read-only')}});
 assert.equal((await make(direct)('inspect_site_cache',{site},stage)).plan.steps[0].status,'available_for_exact_approval');
 for(const [x,actor,orders] of [[direct,read],[{...direct,order:2},stage],[{...direct,parent:'example.test',relativeRoot:'test'},stage],[direct,stage,[2]]]){
  assert.equal((await make(x,orders)('inspect_site_cache',{site},actor)).plan.steps[0].status,'blocked_not_verified');
 }
 const r={...rec,root:'/home/qa/domains/example.test/public_html/test',order:1},policy={parent:r.parent,root:r.root};
 const wp=identifyCache({plugins:[p('elementor')],cacheCategory:[],server:{is_enabled:true},cdn:{is_enabled:true}});
 const op=handler({provider:{resolve:async()=>r,inspectCache:async()=>wp},policies:new Map(),
  wpCacheTargets:new Map([[site,{...policy,mode:'elementor_css',order:1}]]),
  sftp:{configured:()=>true,stagingWpCache:async()=>assert.fail('inspection is read-only')},
  sftpStage:{target:()=>false,enabled:true,policies:new Map([[site,policy]])}});
 assert.deepEqual((await op('inspect_site_cache',{site},stage)).plan.steps,[
  {id:'elementor_css',status:'available_for_exact_approval'},
  {id:'hostinger_server_and_optional_cdn',status:'blocked_not_verified'}
 ]);
});
