import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {handler} from '../src/server.mjs';
import {wpStagingCommand,parseWpCacheReceipt,execFixedWp} from '../src/wp-staging-cache.mjs';
const site='test.example.test',parent='example.test',root='/home/fixture/domains/example.test/public_html/test',order=101;
const mapping={domain:site,parent,root,order,account:'fixture',relativeRoot:'test',type:'wordpress'};
const read={scopes:new Set(['hosting:read'])},write={scopes:new Set(['hosting:read','hosting:stage'])};
test('only a dedicated pinned stage can report or clear the WordPress cache',async()=>{
 const seen=[];
 const make=(allowRocketPurge,actual=mapping)=>handler({
  provider:{resolve:async()=>mapping},storage:{clearCache:async()=>assert.fail('no provider cache fallback')},policies:new Map(),
  wpCacheTargets:new Map([[site,{parent,root,order,allowRocketPurge}]]),
  sftpStage:{enabled:true,policies:new Map([[site,{}]]),scope:async()=>({site:actual,policy:{}}),target:()=>false},
  sftp:{stagingWpCache:async(s,phase)=>{seen.push([s,phase]);return phase==='probe'?{status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:true,elementor:true}:{status:'WP_ROCKET_PAGE_CACHE_VERIFIED'};}}
 });
 assert.equal((await make(false)('resolve_site',{site},read)).wordpress_cache_probe,undefined);
 assert.equal((await make(true)('resolve_site',{site},write)).capabilities.wp_rocket,'staging_only');
 seen.length=0;
 assert.deepEqual((await make(false)('resolve_site',{site},write)).wordpress_cache_probe,{status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:true,elementor:true});
 await assert.rejects(make(false)('clear_staging_cache',{site,confirm_site:site},write),{code:'WP_CACHE_SCOPE_NOT_AUTHORIZED'});
 await assert.rejects(make(true)('clear_staging_cache',{site,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(make(true)('clear_staging_cache',{site,confirm_site:site},read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(make(true,{...mapping,root:root+'2'})('clear_staging_cache',{site,confirm_site:site},write),{code:'WP_CACHE_SCOPE_NOT_AUTHORIZED'});
 assert.deepEqual(seen,[[site,'probe']]);
 assert.equal((await make(true)('clear_staging_cache',{site,confirm_site:site},write)).scope,'wp_rocket_page_only');
 assert.deepEqual(seen,[[site,'probe'],[site,'rocket_page']]);
});
test('fixed commands fail closed on configurable injections; detect Elementor without touching it',()=>{
 const probe=wpStagingCommand(site,root,'probe').command;
 const rocket=wpStagingCommand(site,root,'rocket_page').command;
 assert.match(rocket,/rocket_clean_files\(\[\$expected_url\],null,false\)/);
 assert.match(rocket,/is_multisite/);
 assert.match(rocket,/get_option\(/);
 assert.match(rocket,/wp-rocket\/wp-rocket.php/);
 assert.doesNotMatch(probe,/rocket_clean_files\(\[|flush-css|wp cache flush/);
 assert.throws(()=>wpStagingCommand(site,root,'elementor_css'),{code:'UNSUPPORTED_WP_CACHE_PHASE'});
 assert.throws(()=>wpStagingCommand("foo\';evil.test",root,'probe'),{code:'INVALID_DOMAIN'});
 assert.throws(()=>wpStagingCommand(site,root+';bad','probe'),{code:'UNVERIFIED_PROVIDER_ROOT'});
});
test('do not claim a purge if the SSH process or receipt is wrong',async()=>{
 const result='HMP_CACHE_RECEIPT:{"phase":"rocket_page","verified":true}';
 const client=(data,code,err='')=>({exec(_cmd,cb){
  const ch=new EventEmitter();ch.stderr=new EventEmitter();ch.close=()=>{};
  cb(null,ch);queueMicrotask(()=>{ch.emit('data',Buffer.from(data));ch.stderr.emit('data',Buffer.from(err));ch.emit('close',code);});
 }});
 assert.equal(parseWpCacheReceipt(await execFixedWp(client(result,0),'fixed'),'rocket_page').status,'WP_ROCKET_PAGE_CACHE_VERIFIED');
 assert.throws(()=>parseWpCacheReceipt(result+'\n'+result,'rocket_page'),{code:'WP_CACHE_RECEIPT_MISSING'});
 assert.throws(()=>parseWpCacheReceipt(result,'probe'),{code:'WP_CACHE_OUTPUT_INVALID'});
 assert.deepEqual(parseWpCacheReceipt('HMP_CACHE_RECEIPT:{"phase":"probe","rocket":true,"rocket_root_verified":false,"elementor":true}','probe'),
  {status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:false,elementor:true});
 assert.equal(await execFixedWp(client(result,0,'warning'.repeat(2048)),'fixed'),result);
 await assert.rejects(execFixedWp(client(result,1),'fixed'),{code:'WP_CACHE_COMMAND_NOT_VERIFIED'});
 await assert.rejects(execFixedWp(client('',1,'Error: HMP_TARGET_UNVERIFIED\nSECRET'),'fixed'),{code:'HMP_TARGET_UNVERIFIED'});
 await assert.rejects(execFixedWp(client('a'.repeat(16385),0),'fixed'),{code:'WP_CACHE_STDOUT_LIMIT'});
});
