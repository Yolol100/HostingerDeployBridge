import test from 'node:test';
import assert from 'node:assert/strict';
import {handler} from '../src/server.mjs';
import {GateError} from '../src/security.mjs';
const site='test.example.test', parent='example.test';
const root='/home/fixture/domains/example.test/public_html';
const r={domain:site, parent, root:root+'/test', account:'fixture', order:101, relativeRoot:'test', type:'wordpress'};
const actor=scopes=>({subject:'fixture',scopes:new Set(scopes)});
const read=actor(['hosting:read']),write=actor(['hosting:read','hosting:stage']);
const fake=(target=r,enabled=true,allowCache=false)=>({enabled,target:()=>false,policies:new Map([[site,{}]]),scope:async()=>({site:target,policy:{allowCache}})});
const invoke=opts=>handler({provider:{resolve:async()=>r},policies:new Map(),storage:{},...opts});
test('existing resolver reports SFTP staging without touching files or granting write scope',async()=>{
 const call=invoke({sftp:{configured:()=>true},sftpStage:fake()});
 const report=await call('resolve_site',{site},write);
 assert.equal(report.environment,'approved_staging');
 assert.equal(report.capabilities.stage_file_plan_route,'sftp_staging');
 assert.equal(report.capabilities.stage_write_authorized,true);
 assert.equal(report.capabilities.wp_rocket,'not_exposed');
 assert.equal(report.capabilities.production_file_writes,'not_exposed');
 const readonly=await call('resolve_site',{site},read);
 assert.equal(readonly.file_write_configured,true);
 assert.equal(readonly.capabilities.stage_file_plan_route,null);
 assert.equal(readonly.capabilities.stage_write_authorized,false);
 assert.ok(!JSON.stringify(readonly).includes(root));
});
test('matching domain alone cannot bind staging, and disabled local writes stay off',async()=>{
 for(const changed of [{root:root+'/other'},{account:'different'},{order:99},{parent:'other.example.test'}]){
  const report=await invoke({sftpStage:fake({...r,...changed})})('resolve_site',{site},write);
  assert.equal(report.environment,'unclassified_subdomain');
  assert.equal(report.file_write_configured,false);
 }
 const report=await invoke({storage:fake(r,false,true)})('resolve_site',{site},write);
 assert.equal(report.file_write_configured,false);
 assert.equal(report.capabilities.cache,'hostinger_staging_only');
});
test('provider outage is not an authorization decision or fake success',async()=>{
 let stage=fake();stage.scope=async()=>{throw new GateError('INVENTORY_DEADLINE')};
 await assert.rejects(invoke({sftpStage:stage})('resolve_site',{site},write),{code:'INVENTORY_DEADLINE'});
});

test('CDN action requires exact allowed primary domain, scope and stable hosting package',async()=>{
 const t={...r,domain:parent,parent,root,relativeRoot:''};
 let observed=[];
 const cdnProvider={purgeCdn:async x=>{observed.push(x);return {status:'PROVIDER_CDN_PURGE_ACKNOWLEDGED'};}};
 const call=handler({provider:{resolve:async()=>t},policies:new Map(),storage:{},cdnTargets:new Map([[parent,101]]),cdnProvider});
 await assert.rejects(call('clear_site_cdn',{site:parent,confirm_site:parent},read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(call('clear_site_cdn',{site:parent,confirm_site:site},write),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(call('clear_site_cdn',{site,confirm_site:site},write),{code:'CDN_SITE_NOT_AUTHORIZED'});
 const changed={...t,order:102};
 await assert.rejects(handler({provider:{resolve:async()=>changed},policies:new Map(),storage:{},cdnTargets:new Map([[parent,101]]),cdnProvider})('clear_site_cdn',{site:parent,confirm_site:parent},write),{code:'CDN_SITE_MAPPING_CHANGED'});
 const receipt=await call('clear_site_cdn',{site:parent,confirm_site:parent},write);
 assert.equal(receipt.status,'PROVIDER_CDN_PURGE_ACKNOWLEDGED');
 assert.deepEqual(observed,[t]);
});

test('provider uses native CDN-only endpoint, rejects anomalous receipts and leaves production files untouched',async()=>{
 const {HostingerProvider,ActiveReadProvider}=await import('../src/provider.mjs');
 const t={...r,domain:parent,parent,root,relativeRoot:''};
 let count=0,reply={message:'Request accepted'};
 const opts={token:'synthetic-only-token',orders:[101],request:async(url,req)=>{
  count++;assert.equal(req.method,'DELETE');
  assert.equal(url,'https://developers.hostinger.com/api/hosting/v1/accounts/fixture/websites/example.test/cdn/purge');
  return reply;
 }};
 const h=new HostingerProvider(opts);
 assert.equal((await h.purgeCdn(t)).scope,'cdn');
 reply={message:'unverified'};
 await assert.rejects(h.purgeCdn(t),{code:'CDN_PURGE_NOT_ACKNOWLEDGED'});
 await assert.rejects(h.purgeCdn(r),{code:'EXACT_PRINCIPAL_CDN_SITE_REQUIRED'});
 await assert.rejects(new ActiveReadProvider(opts).purgeCdn(t),{code:'READ_ONLY_PROVIDER'});
 assert.equal(count,2);
});

test('subdomain inventory classifies exact SFTP stage candidates without authorizing writes by name',async()=>{
 const parentRow={...r,domain:parent,parent,root,relativeRoot:''};
 const target2={...r,domain:'staging.example.test',root:root+'/staging',relativeRoot:'staging'};
 const policies=new Map([[site,{site,parent,root:r.root}],[target2.domain,{site:target2.domain,parent,root:root+'/wrong'}]]);
 const call=handler({provider:{resolve:async()=>parentRow,subdomains:async()=>[r,target2]},storage:{},policies:new Map(),
   sftpStage:{target:()=>false,policies},sftp:{configured:x=>x===site}});
 const a=await call('list_subdomains',{site:parent},read);
 assert.deepEqual(a.subdomains.map(x=>[x.environment,x.exact_sftp_binding_configured]),[['configured_staging_candidate',true],['unclassified',false]]);
});

test('one Hostinger Retry-After cooldown is shared by read and write providers without retries',async()=>{
 const {HostingerProvider,ActiveReadProvider}=await import('../src/provider.mjs');
 const {hostingerRetryAfterMs}=await import('../src/security.mjs');
 assert.equal(hostingerRetryAfterMs('9',0),9000);
 assert.equal(hostingerRetryAfterMs('Thu, 01 Jan 1970 00:01:00 GMT',3000),57000);
 assert.equal(hostingerRetryAfterMs('unexpected',0),60000);
 let ms=1000,calls=0;
 const opt={token:'synthetic-only-token',orders:[101],rateLimit:{until:0},now:()=>ms,request:async()=>{
  if(++calls===1)throw Object.assign(new GateError('UPSTREAM_HTTP_429'),{retryAfterMs:17000});
  return {ok:true};
 }};
 const a=new ActiveReadProvider(opt),b=new HostingerProvider(opt);
 await assert.rejects(a.call('/websites'),{code:'UPSTREAM_HTTP_429',retryAfterMs:17000});
 ms=2000;
 await assert.rejects(b.call('/exact','', 'DELETE'),{code:'UPSTREAM_HTTP_429',retryAfterMs:16000});
 assert.equal(calls,1);
 ms=18001;assert.deepEqual(await a.call('/websites'),{ok:true});
 assert.equal(calls,2);
});

test('CDN staging plan checks confirmation, role, pinned scope and never falls back to parent',async()=>{
 const stagingCdnTargets=new Map([[site,{parent,order:101,relativeRoot:'test'}]]);
 const hits=[];
 const cdnProvider={purgeCdn:async()=>assert.fail('no parent purge'),purgeStagingCdn:async value=>{hits.push(value);return {status:'PROVIDER_CDN_PURGE_ACKNOWLEDGED'};}};
 const use=opts=>invoke({stagingCdnTargets,sftpStage:fake(),cdnProvider,...opts});
 assert.equal((await use({})('resolve_site',{site},write)).capabilities.hostinger_cdn,'configured_not_probed');
 assert.equal((await use({})('resolve_site',{site},read)).capabilities.hostinger_cdn,'not_configured');
 await assert.rejects(use({})('clear_site_cdn',{site,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(use({})('clear_site_cdn',{site,confirm_site:site},read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(use({})('clear_site_cdn',{site:parent,confirm_site:parent},write),{code:'CDN_SITE_NOT_AUTHORIZED'});
 await assert.rejects(use({sftpStage:fake({...r,root:root+'/wrong'})})('clear_site_cdn',{site,confirm_site:site},write),{code:'CDN_SITE_MAPPING_CHANGED'});
 assert.equal(hits.length,0);
 assert.equal((await use({})('clear_site_cdn',{site,confirm_site:site},write)).status,'PROVIDER_CDN_PURGE_ACKNOWLEDGED');
 assert.deepEqual(hits,[r]);
 const legacy=use({cdnProvider:{purgeCdn:async()=>assert.fail('no primary purge'),purgeStagingCdn:async()=>assert.fail('wrong provider')},stagingCdnProvider:cdnProvider,storage:{clearCache:async()=>assert.fail('no origin fallback')}});
 await assert.rejects(legacy('clear_staging_cache',{site,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 assert.equal((await legacy('clear_staging_cache',{site,confirm_site:site},write)).status,'PROVIDER_CDN_PURGE_ACKNOWLEDGED');
 assert.deepEqual(hits,[r,r]);
});
test('provider stages CDN only after exact direct inventory match and enabled status',async()=>{
 const {HostingerProvider,ActiveReadProvider}=await import('../src/provider.mjs');
 const t={...r,parentRoot:root};
 const exact={domain:site,parent_domain:parent,order_id:r.order,root_directory:r.root,username:r.account,is_enabled:true};
 const sequence=[];
 let entry=exact, enabled=true, count=1;
 const options={token:'synthetic-only-token',orders:[101],request:async(url,req)=>{
  const u=new URL(url);sequence.push([req.method,u.pathname]);
  if(u.pathname.endsWith('/websites')){
   assert.equal(u.searchParams.get('domain'),site);
   assert.equal(u.searchParams.get('order_id'),'101');
   return {data:[entry],meta:{total:count,current_page:1}};
  }
  if(u.pathname.endsWith('/cdn/status'))return {is_enabled:enabled};
  assert.equal(u.pathname,'/api/hosting/v1/accounts/fixture/websites/test.example.test/cdn/purge');
  assert.equal(req.method,'DELETE');return {message:'Request accepted'};
 }};
 const provider=new HostingerProvider(options);
 entry={...exact,parent_domain:'wrong.test'};
 await assert.rejects(provider.purgeStagingCdn(t),{code:'STAGING_CDN_DIRECT_MAPPING_REQUIRED'});
 entry=exact;count=2;
 await assert.rejects(provider.purgeStagingCdn(t),{code:'STAGING_CDN_DIRECT_MAPPING_REQUIRED'});
 count=1;enabled=false;
 await assert.rejects(provider.purgeStagingCdn(t),{code:'STAGING_CDN_NOT_VERIFIED_ENABLED'});
 await assert.rejects(new ActiveReadProvider(options).purgeStagingCdn(t),{code:'READ_ONLY_PROVIDER'});
 assert.ok(sequence.every(([verb])=>verb==='GET'));
 enabled=true;
 assert.equal((await provider.purgeStagingCdn(t)).site,site);
 assert.equal(sequence.filter(([verb])=>verb==='DELETE').length,1);
});
