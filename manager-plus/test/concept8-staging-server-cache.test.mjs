import test from 'node:test';
import assert from 'node:assert/strict';
import {HostingerProvider,ActiveReadProvider} from '../src/provider.mjs';
import {handler} from '../src/server.mjs';
const domain='test.concept-webactueel-8.com',parent='concept-webactueel-8.com',account='fixture',order=12;
const parentRoot='/home/'+account+'/domains/'+parent+'/public_html',root=parentRoot+'/test';
const site={domain,parent,root,parentRoot,relativeRoot:'test',account,order};
const row={domain,parent_domain:parent,root_directory:root,username:account,order_id:order,is_enabled:true};
function mock({record=row,server={is_enabled:true,is_cacheless_mode_enabled:false},cdn={is_enabled:false},orders=[order]}={}){
 const mutations=[];const p=new HostingerProvider({token:'synthetic-fixture-token',orders,request:async (url,{method})=>{
  const u=new URL(url),base='/accounts/'+account+'/websites/'+domain;
  if(u.pathname.endsWith('/websites'))return {data:[record],meta:{current_page:1,total:1}};
  if(u.pathname.endsWith(base+'/cache/status'))return server;
  if(u.pathname.endsWith(base+'/cdn/status'))return cdn;
  assert.ok(u.pathname.endsWith(base+'/cache/clear'));assert.equal(u.search,'');mutations.push(method);return null;
 }});
 return {p,mutations};
}
test('isolated Concept 8 test clears only exact registered subdomain and acknowledges, not frontend proof',async()=>{
 const {p,mutations}=mock();
 assert.equal((await p.purgeConcept8StagingServerCache(site)).frontend_verified,false);
 assert.deepEqual(mutations,['DELETE']);
});
test('inactive or uncertain cache, active CDN, wrong identity and production never write',async()=>{
 for(const [opts,target,code] of [
  [{}, {...site,domain:parent}, 'EXACT_STAGING_SERVER_CACHE_SITE_REQUIRED'],
  [{orders:[1,order]},site,'EXACT_STAGING_SERVER_CACHE_SITE_REQUIRED'],
  [{record:{...row,domain:parent}},site,'STAGING_SERVER_CACHE_DIRECT_MAPPING_REQUIRED'],
  [{server:{is_enabled:false}},site,'STAGING_SERVER_CACHE_NOT_VERIFIED_ENABLED'],
  [{server:{is_enabled:true}},site,'STAGING_SERVER_CACHE_NOT_VERIFIED_ENABLED'],
  [{cdn:{is_enabled:true}},site,'STAGING_CDN_MUST_BE_VERIFIED_INACTIVE'],
  [{cdn:{}},site,'STAGING_CDN_MUST_BE_VERIFIED_INACTIVE']]){
  const {p,mutations}=mock(opts);await assert.rejects(p.purgeConcept8StagingServerCache(target),{code});assert.deepEqual(mutations,[]);
 }
 const ro=new ActiveReadProvider({token:'synthetic-fixture-token',orders:[order],request:()=>assert.fail()});
 await assert.rejects(ro.purgeConcept8StagingServerCache(site),{code:'READ_ONLY_PROVIDER'});
});
test('app requires stage access, explicit subdomain match, activation and only one call',async()=>{
 const action='clear_concept8_staging_server_cache', args={site:domain,confirm_site:domain};
 const owner={scopes:new Set(['hosting:read','hosting:stage'])},read={scopes:new Set(['hosting:read'])};
 let calls=0;
 const fn=handler({policies:new Map(),sftpStage:{enabled:true,target:()=>false,policies:new Map([[domain,{}]]),scope:async()=>({site})},
  concept8ServerCacheProvider:{purgeConcept8StagingServerCache:async()=>++calls}});
 await assert.rejects(fn(action,args,read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(fn(action,{site:parent,confirm_site:parent},owner),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(handler({policies:new Map()})(action,args,owner),{code:'STAGING_SERVER_CACHE_NOT_AUTHORIZED'});
 assert.equal(await fn(action,args,owner),1);
 await assert.rejects(fn(action,args,owner),{code:'STAGING_SERVER_CACHE_ALREADY_ATTEMPTED'});
});
