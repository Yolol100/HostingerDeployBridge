import test from 'node:test';
import assert from 'node:assert/strict';
import {HostingerProvider,ActiveReadProvider} from '../src/provider.mjs';
import {handler} from '../src/server.mjs';
const site='test.concept-webactueel-4.com',parent='concept-webactueel-4.com',account='u123',order=10;
const parentRoot='/home/'+account+'/domains/'+parent+'/public_html';
const target={domain:site,parent,order,account,relativeRoot:'test',root:parentRoot+'/test',parentRoot};
const exact={domain:site,parent_domain:parent,order_id:order,root_directory:target.root,username:account,is_enabled:true};

test('Concept 4 CDN verifies one direct registration and deletes only the exact staging CDN cache',async()=>{
 let row=exact,enabled=true,count=1;const calls=[];
 const opts={token:'test-only-fixture-token',orders:[order],request:async(url,r)=>{
  const u=new URL(url);calls.push([r.method,u.pathname]);
  if(u.pathname==='/api/hosting/v1/websites'){
   assert.equal(u.searchParams.get('domain'),site);assert.equal(u.searchParams.get('order_id'),String(order));
   return {data:[row],meta:{total:count,current_page:1}};
  }
  const base='/api/hosting/v1/accounts/'+account+'/websites/'+site+'/cdn';
  if(u.pathname===base+'/status'){assert.equal(r.method,'GET');return {is_enabled:enabled};}
  assert.equal(u.pathname,base+'/purge');assert.equal(r.method,'DELETE');assert.equal(u.search,'');return {message:'Request accepted'};
 }};
 const p=new HostingerProvider(opts);
 await assert.rejects(p.purgeConcept4StagingCdn({...target,domain:parent}),{code:'EXACT_STAGING_CDN_SITE_REQUIRED'});
 await assert.rejects(p.purgeConcept4StagingCdn({...target,root:parentRoot+'/wrong'}),{code:'EXACT_STAGING_CDN_SITE_REQUIRED'});
 assert.equal(calls.length,0);
 row={...exact,username:'u999'};await assert.rejects(p.purgeConcept4StagingCdn(target),{code:'STAGING_CDN_DIRECT_MAPPING_REQUIRED'});
 row=exact;count=2;await assert.rejects(p.purgeConcept4StagingCdn(target),{code:'STAGING_CDN_DIRECT_MAPPING_REQUIRED'});
 count=1;enabled=false;await assert.rejects(p.purgeConcept4StagingCdn(target),{code:'STAGING_CDN_NOT_VERIFIED_ENABLED'});
 await assert.rejects(new ActiveReadProvider(opts).purgeConcept4StagingCdn(target),{code:'READ_ONLY_PROVIDER'});
 assert.ok(calls.every(([method])=>method==='GET'));
 enabled=true;
 const out=await p.purgeConcept4StagingCdn(target);assert.equal(out.scope,'staging_cdn_only');
 assert.equal(calls.filter(([method])=>method==='DELETE').length,1);
});

test('exact staging CDN tool is default off, writable scope and explicit confirm required, called only once',async()=>{
 const name='clear_concept4_staging_cdn',read={scopes:new Set(['hosting:read'])},write={scopes:new Set(['hosting:read','hosting:stage'])};
 const args={site,confirm_site:site};let writes=0;
 const setup={policies:new Map(),storage:{},sftpStage:{target:()=>false,enabled:true,policies:new Map([[site,{}]]),scope:async s=>{assert.equal(s,site);return {site:target};}}};
 await assert.rejects(handler(setup)(name,args,write),{code:'STAGING_CDN_NOT_AUTHORIZED'});
 const f=handler({...setup,concept4CdnProvider:{purgeConcept4StagingCdn:async t=>{assert.strictEqual(t,target);writes++;return {ok:true};}}});
 await assert.rejects(f(name,args,read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(f(name,{site,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(f(name,{site:parent,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 assert.equal(writes,0);
 assert.equal((await f(name,args,write)).ok,true);
 await assert.rejects(f(name,args,write),{code:'STAGING_CDN_ALREADY_ATTEMPTED'});
 assert.equal(writes,1);
});
