import test from 'node:test';
import assert from 'node:assert/strict';
import {handler} from '../src/server.mjs';

const site='test.concept-webactueel-4.com',parent='concept-webactueel-4.com';
const stage={scopes:new Set(['hosting:read','hosting:stage'])},read={scopes:new Set(['hosting:read'])};
const tool='clear_site_cache_layer';
const args=layer=>({site,confirm_site:site,layer,confirm_layer:layer});
function harness({enabled=true,active=true,resolved=site,stale=false}={}){
 const calls=[];
 const r={domain:resolved,parent,order:1,account:'u1',root:'/home/u1/domains/'+parent+'/public_html/test',relativeRoot:'test',type:'wordpress'};
 const sftpStage={enabled:true,target:()=>false,policies:new Map([[site,{site,parent,root:r.root}]]),
  scope:async()=>({site:stale?{...r,account:'u2'}:r})};
 const op=handler({policies:new Map(),cacheLayerEnabled:enabled,provider:{
  resolve:async()=>r,inspectCache:async()=>({page_builders:active?[{id:'elementor'}]:[],cache_plugins:[],plugin_inventory:'none_in_provider_inventory',server_cache:'active',cdn_cache:active?'active':'inactive'})
 },sftpStage,layerStagingCdnProvider:{orders:[1],purgeConcept4StagingCdn:async()=>{calls.push('cdn');return {scope:'staging_cdn_only'};}},
 wpCacheTargets:new Map([[site,{mode:'elementor_css',parent,order:1,root:r.root}]]),
 sftp:{configured:()=>true,stagingWpCache:async()=>{calls.push('elementor');return {status:'VERIFIED'};}}});
 return {op,calls};
}
test('plan and execute exactly one confirmed active layer without cascading to other caches',async()=>{
 const {op,calls}=harness();
 assert.deepEqual((await op('inspect_site_cache',{site},stage)).plan.steps.map(x=>[x.id,x.status]),[
  ['elementor_css','available_for_exact_approval'],['hostinger_server_and_optional_cdn','blocked_not_verified'],['hostinger_cdn_only','available_for_exact_approval']]);
 assert.deepEqual(calls,[]);
 assert.equal((await op(tool,args('hostinger_cdn_only'),stage)).scope,'staging_cdn_only');
 assert.deepEqual(calls,['cdn']);
 assert.equal((await op(tool,args('elementor_css'),stage)).scope,'elementor_generated_files');
 assert.deepEqual(calls,['cdn','elementor']);
});
test('blocked scope, inactive caches, unsupported layers and changed site cannot dispatch',async()=>{
 const cdn=args('hostinger_cdn_only');
 for(const [opts,actual,actor,error] of [
  [{enabled:false},cdn,stage,'EXACT_CACHE_LAYER_APPROVAL_REQUIRED'],
  [{},cdn,read,'INSUFFICIENT_SCOPE'],
  [{},{...cdn,confirm_site:parent},stage,'EXACT_CACHE_LAYER_APPROVAL_REQUIRED'],
  [{},{...cdn,confirm_layer:'elementor_css'},stage,'EXACT_CACHE_LAYER_APPROVAL_REQUIRED'],
  [{},args('hostinger_server_and_optional_cdn'),stage,'EXACT_CACHE_LAYER_APPROVAL_REQUIRED'],
  [{active:false},cdn,stage,'CACHE_LAYER_NOT_VERIFIED_ACTIVE'],
  [{active:false},args('elementor_css'),stage,'CACHE_LAYER_NOT_VERIFIED_ACTIVE'],
  [{resolved:parent},cdn,stage,'CACHE_LAYER_NOT_AUTHORIZED'],
  [{stale:true},args('elementor_css'),stage,'CACHE_LAYER_MAPPING_CHANGED'],
 ]){
  const {op,calls}=harness(opts);
  await assert.rejects(op(tool,actual,actor),{code:error});
  assert.deepEqual(calls,[]);
 }
});
