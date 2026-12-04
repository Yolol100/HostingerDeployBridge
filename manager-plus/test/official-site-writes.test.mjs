import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {createOfficialReadBridge,loadOfficialRuntime} from '../src/official-engine.mjs';
import {reviewedOfficialWrites,createOfficialApprovalVerifier,officialPlanDigest} from '../src/official-site-writes.mjs';
import {GateError} from '../src/security.mjs';
const runtime=await loadOfficialRuntime(),ops=runtime.operations;
const site='fixture.example.test',username='fixture_account',software='fixture-wp',sub='fixture-owner',order=17,now=100000;
const issuer='https://approvals.example.test/',audience='https://manager.example.test/mcp';
const signing=generateKeyPairSync('rsa',{modulusLength:2048});
const actor={subject:sub,scopes:new Set(['hosting:read','hosting:production'])};
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
function approve(plan,overrides={}){
 const h=Buffer.from(JSON.stringify({alg:'RS256',typ:'hmp-official-operation-approval+jwt',kid:'fixture-key'})).toString('base64url');
 const p=Buffer.from(JSON.stringify({iss:issuer,aud:audience,sub,scope:'hosting:official:approve',site:plan.site,action:plan.action,plan_id:plan.id,approval_sha256:officialPlanDigest(plan),iat:now,exp:now+60,jti:randomUUID(),...overrides})).toString('base64url');
 return h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),signing.privateKey).toString('base64url');
}
function fixture({pending=false,fail=false,writeEnabled=true,initialLlmstxt=false,initialSSL='active',initialCDN=true,badAck=false,domainCollision=false}={}){
 const used=new Set(),calls=[];
 let maintenance=false,cache=false,llmstxt=initialLlmstxt,pluginActive=false,themeActive='old-theme',version='1.0.0',currentSoftware=software;
 let settings={ssl_status:initialSSL,httpsRedirect:false,cdn:initialCDN,cache:false,cachelessMode:false},collision=domainCollision;
 const auth=createOfficialApprovalVerifier({issuer,audience,publicJwk:signing.publicKey.export({format:'jwk'}),kid:'fixture-key',now:()=>now,consume:async r=>{if(used.has(r.id))return false;used.add(r.id);return true}});
 const invoke=async(_,input)=>{
  const {operation,params}=input;calls.push({operation,params});let result;
  if(operation==='hosting_websites_list'){
    const row={domain:site,username,order_id:order,website_type:'wordpress',is_enabled:true};
    const data=collision&&params.order_id===undefined?[row,{...row,username:'other_account',order_id:999}]:[row];
    result={data,meta:{total:data.length,current_page:1}};
  }else if(operation==='hosting_websites_get-settings'){
    assert.deepEqual(params,{domain:site});
    result={domain:site,ssl:{status:settings.ssl_status,is_https_redirect_enabled:settings.httpsRedirect},cdn:{is_enabled:settings.cdn},cache:{is_enabled:settings.cache,is_cacheless_mode_enabled:settings.cachelessMode}};
  }else if(operation==='hosting_websites_update-settings'){
    assert.equal(params.domain,site);const {domain:_,...changes}=params;
    assert.equal(Object.keys(changes).length,1);
    if(!pending)settings={...settings,...changes};
    result={domain:site,applied:badAck?{}:changes,failed:null,skipped:[]};
  }else if(operation==='hosting_cache_clear'){
    assert.deepEqual(Object.keys(params).sort(),['domain','scope']);
    result={domain:site,cleared:badAck?'unexpected':params.scope,directory:null,response:{success:true}};
  }
  else if(operation==='wordpress_installations_list')result=[{domain:site,username,id:currentSoftware,is_valid:true}];
  else if(operation==='wordpress_maintenance_show-status')result={status:maintenance?'enabled':'disabled'};
  else if(operation==='wordpress_object-cache_show-memcached-status')result={status:cache?'active':'inactive'};
  else if(operation==='wordpress_ai-tools_show-option-status')result={is_llmstxt_enabled:llmstxt,is_web2agent_enabled:null};
  else if(operation==='wordpress_plugins_list-installed')result=[{name:'fixture-plugin',version,status:pluginActive?'active':'inactive'}];
  else if(operation==='wordpress_themes_list-installed')result=['old-theme','new-theme'].map(name=>({name,version:'1.0.0',status:themeActive===name?'active':'inactive'}));
  else if(operation==='wordpress_litespeed-cache_show-lite-speed-status')result={is_installed:true,is_active:true};
  else{
   assert.equal(params.username,username);assert.equal(params.software,currentSoftware);
   if(fail)return {isError:true,content:[{type:'text',text:'synthetic failure'}]};
   if(!pending){
    if(operation==='wordpress_maintenance_toggle')maintenance=params.enabled;
    else if(operation==='wordpress_object-cache_toggle-memcached')cache=params.enabled;
    else if(operation==='wordpress_ai-tools_set-option-status'){assert.equal(params.option,'llmstxt');llmstxt=params.enable;}
    else if(operation==='wordpress_plugins_activate')pluginActive=true;
    else if(operation==='wordpress_plugins_deactivate')pluginActive=false;
    else if(operation==='wordpress_themes_activate')themeActive=params.theme;
    else if(operation!=='wordpress_litespeed-cache_purge-lite-speed')assert.fail('unreviewed write');
   }
   result={success:true};
  }
  return {content:[{type:'text',text:JSON.stringify(result)}]};
 };
 const bridge=createOfficialReadBridge({operations:ops,searchOperations:runtime.searchOperations,invoke,orders:[order],...(writeEnabled?{writeOptions:{authorizeApproval:auth,authorizeSite:({site:target,subject})=>target===site&&subject===sub,now:()=>now}}:{})});
 const prepare=(action,input)=>bridge('official_prepare_site_change',{site,action,input},actor);
 const apply=(p,receipt=approve(p.plan))=>bridge('official_apply_site_change',{plan:p.plan,approval_sha256:p.approval_sha256,receipt},actor);
 const inspect=p=>bridge('official_inspect_site_change',{plan:p.plan,approval_sha256:p.approval_sha256},actor);
 return {bridge,prepare,apply,inspect,calls,used,driftVersion:()=>{version='2.0.0'},driftIdentity:()=>{currentSoftware='different-wp'},activate:()=>{pluginActive=true},collide:()=>{collision=true},driftSettings:()=>{settings={...settings,cachelessMode:!settings.cachelessMode}}};
}
test('actual official catalog provides nine reviewed write policies with exact methods, paths or pinned custom handlers',()=>{
 assert.equal(reviewedOfficialWrites(ops).length,9);
 const changed=ops.map(op=>op.name==='wordpress_maintenance_toggle'?{...op,path:'/wrong'}:op);
 assert.equal(reviewedOfficialWrites(changed).length,8);
});
test('reviewed official writes require production scope and an explicitly configured approval gate',async()=>{
 const f=fixture({writeEnabled:false});
 await denied(f.prepare('maintenance',{enabled:true}),'OFFICIAL_WRITES_NOT_CONFIGURED');
 assert.equal(f.calls.length,0);
 const g=fixture();
 await denied(g.bridge('official_prepare_site_change',{site,action:'maintenance',input:{enabled:true}},{...actor,scopes:new Set(['hosting:read','hosting:stage'])}),'PRODUCTION_AUTHORIZATION_REQUIRED');
 await denied(g.prepare('arbitrary_operation',{}),'OFFICIAL_WRITE_POLICY_NOT_AVAILABLE');
 assert.equal(g.calls.length,0);
});
test('maintenance and object-cache changes reuse official operations, exact approvals and state readback',async()=>{
 const f=fixture();
 for(const [action,operation] of [['maintenance','wordpress_maintenance_toggle'],['object_cache','wordpress_object-cache_toggle-memcached']]){
  const p=await f.prepare(action,{enabled:true});assert.equal(p.status,'OFFICIAL_PLAN_PREPARED_NO_WRITE');
  assert.equal(f.calls.filter(x=>x.operation===operation).length,0);
  await denied(f.apply(p,approve(p.plan,{site:'different.example.test'})),'OFFICIAL_APPROVAL_POLICY_REJECTED');
  assert.equal(f.used.size,action==='maintenance'?0:1);
  const r=await f.apply(p);assert.equal(r.status,'OFFICIAL_EXPECTED_STATE_VERIFIED');assert.equal(r.readback_verified,true);
  assert.deepEqual(f.calls.find(x=>x.operation===operation).params,{username,software,enabled:true});
  await denied(f.prepare(action,{enabled:true}),'OFFICIAL_CHANGE_NOOP');
 }
});
test('async plugin and theme changes distinguish queued jobs from actual readback',async()=>{
 const f=fixture({pending:true});
 const p=await f.prepare('plugin_activate',{plugin:'fixture-plugin'});
 const result=await f.apply(p);
 assert.equal(result.status,'OFFICIAL_JOB_ACKNOWLEDGED_PENDING_READBACK');assert.equal(result.readback_verified,false);
 assert.equal((await f.inspect(p)).status,'BASELINE_STATE_OBSERVED');
 await denied(f.apply(p,approve(p.plan)),'OFFICIAL_PLAN_REPLAY_OR_STORAGE_FAILURE');
 f.activate();assert.equal((await f.inspect(p)).status,'EXPECTED_STATE_OBSERVED');
 const g=fixture();const a=await g.prepare('plugin_activate',{plugin:'fixture-plugin'});assert.equal((await g.apply(a)).readback_verified,true);
 const d=await g.prepare('plugin_deactivate',{plugin:'fixture-plugin'});assert.equal((await g.apply(d)).readback_verified,true);
 const theme=await g.prepare('theme_activate',{theme:'new-theme'});assert.equal((await g.apply(theme)).current.active,'new-theme');
});
test('plan baseline, installation identity, path inputs and digest are checked before provider writes',async()=>{
 const f=fixture(),p=await f.prepare('plugin_activate',{plugin:'fixture-plugin'});f.driftVersion();
 await denied(f.apply(p),'OFFICIAL_WRITE_BASELINE_CHANGED');
 assert.equal(f.used.size,0);
 const g=fixture(),q=await g.prepare('maintenance',{enabled:true});g.driftIdentity();
 await denied(g.apply(q),'OFFICIAL_WRITE_TARGET_CHANGED');
 await denied(g.prepare('plugin_activate',{plugin:'../outside'}),'INVALID_OFFICIAL_PACKAGE');
 await denied(g.bridge('official_apply_site_change',{plan:q.plan,approval_sha256:'0'.repeat(64),receipt:approve(q.plan)},actor),'OFFICIAL_PLAN_OWNER_OR_DIGEST_MISMATCH');
});
test('cache purge remains acknowledgement only and uncertain failures cannot be retried',async()=>{
 const f=fixture(),p=await f.prepare('litespeed_purge',{});
 assert.equal((await f.apply(p)).status,'PROVIDER_ACKNOWLEDGED_CACHE_PURGE_NOT_VERIFIED');
 await denied(f.apply(p),'OFFICIAL_PLAN_REPLAY_OR_STORAGE_FAILURE');
 const g=fixture({fail:true}),q=await g.prepare('maintenance',{enabled:true});
 await denied(g.apply(q),'OFFICIAL_CHANGE_UNCERTAIN_INSPECT_PLAN_DO_NOT_RETRY');
 await denied(g.apply(q),'OFFICIAL_PLAN_REPLAY_OR_STORAGE_FAILURE');
 assert.equal(g.calls.filter(x=>x.operation==='wordpress_maintenance_toggle').length,1);
});

test('production official site authorization is independent of the broader read inventory',async()=>{
 const f=fixture();
 await denied(f.bridge('official_prepare_site_change',{site:'other.example.test',action:'maintenance',input:{enabled:true}},actor),'OFFICIAL_WRITE_SITE_NOT_AUTHORIZED');
 assert.equal(f.calls.length,0);
});

test('catalog metadata distinguishes reviewed writes from live permission and directs to the exact approval flow',async()=>{
 const f=fixture();
 const readOnly={...actor,scopes:new Set(['hosting:read'])};
 async function find(a){
  let offset=0;
  do{
   const p=await f.bridge('official_catalog_coverage',{offset,limit:100},a);
   const item=p.operations.find(x=>x.operation==='wordpress_maintenance_toggle');
   if(item)return item;
   offset=p.next_offset;
  }while(offset!==null);
  assert.fail('reviewed operation missing from catalog');
 }
 const ready=await find(actor),deniedRead=await find(readOnly);
 assert.equal(ready.execution,'official_prepare_site_change');
 assert.equal(ready.site_write_action,'maintenance');
 assert.equal(ready.requires_site_and_owner_approval,true);
 assert.equal(ready.live_execution_verified,false);
 assert.equal(deniedRead.enabled_in_manager_plus,false);
 assert.equal(deniedRead.execution,'OFFICIAL_WRITE_AUTHORIZATION_REQUIRED');
 assert.equal(f.calls.length,0);
});

test('llms.txt option requires known baseline, exact approved state and excludes web2agent',async()=>{
 const f=fixture(),p=await f.prepare('llmstxt',{enabled:true});
 assert.equal(p.plan.before.enabled,false);assert.equal(p.plan.after.enabled,true);
 assert.equal((await f.apply(p)).readback_verified,true);
 assert.deepEqual(f.calls.find(x=>x.operation==='wordpress_ai-tools_set-option-status').params,{username,software,option:'llmstxt',enable:true});
 const inverse=await f.prepare('llmstxt',{enabled:false});assert.equal((await f.apply(inverse)).readback_verified,true);
 const unknown=fixture({initialLlmstxt:null});await denied(unknown.prepare('llmstxt',{enabled:true}),'LLMSTXT_BASELINE_UNKNOWN');
 await denied(f.prepare('llmstxt',{enabled:true,option:'web2agent'}),'INVALID_ARGUMENTS');
 assert.equal(unknown.calls.filter(x=>x.operation==='wordpress_ai-tools_set-option-status').length,0);
});

test('hosting settings apply exactly one signed setting and verify complete provider readback',async()=>{
 const f=fixture();
 for(const [setting,enabled] of [['cache',true],['cachelessMode',true],['httpsRedirect',true],['cdn',false]]){
   const p=await f.prepare('hosting_settings',{setting,enabled});
   assert.equal(p.plan.after[setting],enabled);
   assert.equal(f.calls.filter(x=>x.operation==='hosting_websites_update-settings').length,['cache','cachelessMode','httpsRedirect','cdn'].indexOf(setting));
   const result=await f.apply(p);assert.equal(result.readback_verified,true);
   assert.deepEqual(f.calls.filter(x=>x.operation==='hosting_websites_update-settings').at(-1).params,{domain:site,[setting]:enabled});
 }
 const inverse=await f.prepare('hosting_settings',{setting:'cdn',enabled:true});
 assert.equal((await f.apply(inverse)).readback_verified,true);
 await denied(f.prepare('hosting_settings',{setting:'cache',enabled:true}),'OFFICIAL_CHANGE_NOOP');
 await denied(f.prepare('hosting_settings',{setting:'cache',enabled:true,cdn:false}),'INVALID_ARGUMENTS');
 await denied(f.prepare('hosting_settings',{setting:'arbitrary',enabled:true}),'INVALID_HOSTING_SETTING');
});
test('domain-only custom operations fail closed on global account collisions and baseline drift',async()=>{
 const f=fixture({domainCollision:true});
 await denied(f.prepare('hosting_settings',{setting:'cache',enabled:true}),'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
 await denied(f.bridge('official_site_read',{site,action:'hosting_website_settings'},actor),'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
 assert.equal(f.calls.filter(x=>x.operation==='hosting_websites_get-settings'||x.operation==='hosting_websites_update-settings').length,0);
 const g=fixture(),p=await g.prepare('hosting_settings',{setting:'cache',enabled:true});g.collide();
 await denied(g.apply(p),'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');assert.equal(g.used.size,0);
 const h=fixture(),q=await h.prepare('hosting_settings',{setting:'cache',enabled:true});h.driftSettings();
 await denied(h.apply(q),'OFFICIAL_WRITE_BASELINE_CHANGED');assert.equal(h.used.size,0);
});
test('hosting HTTPS changes require active SSL; asynchronous configuration and uncertain acknowledgements are not verified success',async()=>{
 const f=fixture({initialSSL:'expired'});
 await denied(f.prepare('hosting_settings',{setting:'httpsRedirect',enabled:true}),'HOSTING_ACTIVE_SSL_REQUIRED');
 const pending=fixture({pending:true}),p=await pending.prepare('hosting_settings',{setting:'cachelessMode',enabled:true});
 const result=await pending.apply(p);assert.equal(result.status,'OFFICIAL_JOB_ACKNOWLEDGED_PENDING_READBACK');assert.equal(result.readback_verified,false);
 const broken=fixture({badAck:true}),q=await broken.prepare('hosting_settings',{setting:'cache',enabled:true});
 await denied(broken.apply(q),'OFFICIAL_CHANGE_UNCERTAIN_INSPECT_PLAN_DO_NOT_RETRY');
 await denied(broken.apply(q),'OFFICIAL_WRITE_BASELINE_CHANGED');
 assert.equal(broken.calls.filter(x=>x.operation==='hosting_websites_update-settings').length,1);
});
test('hosting cache purge uses exact scope, requires CDN when selected and never claims verified purge',async()=>{
 const f=fixture();
 for(const scope of ['all','cdn']){
  const p=await f.prepare('hosting_cache_purge',{scope});
  assert.equal((await f.apply(p)).status,'PROVIDER_ACKNOWLEDGED_CACHE_PURGE_NOT_VERIFIED');
  assert.equal((await f.inspect(p)).status,'CACHE_PURGE_NOT_INFERABLE_FROM_STATUS');
  await denied(f.apply(p),'OFFICIAL_PLAN_REPLAY_OR_STORAGE_FAILURE');
 }
 await denied(f.prepare('hosting_cache_purge',{scope:'all',directory:'other'}),'INVALID_ARGUMENTS');
 await denied(fixture({initialCDN:false}).prepare('hosting_cache_purge',{scope:'cdn'}),'HOSTING_CDN_NOT_ENABLED');
 const broken=fixture({badAck:true}),q=await broken.prepare('hosting_cache_purge',{scope:'all'});
 await denied(broken.apply(q),'OFFICIAL_CHANGE_UNCERTAIN_INSPECT_PLAN_DO_NOT_RETRY');
});
test('custom write policies reject handler or schema drift',()=>{
 for(const changed of [
   ops.map(x=>x.name==='hosting_websites_update-settings'?{...x,handlerMethod:'different'}:x),
   ops.map(x=>x.name==='hosting_cache_clear'?{...x,inputSchema:{...x.inputSchema,properties:{...x.inputSchema.properties,unexpected:{type:'string'}}}}:x)
 ])assert.equal(reviewedOfficialWrites(changed).length,8);
 assert.equal(reviewedOfficialWrites(ops.map(x=>x.name==='hosting_websites_get-settings'?{...x,handlerMethod:'different'}:x)).length,7);
});
