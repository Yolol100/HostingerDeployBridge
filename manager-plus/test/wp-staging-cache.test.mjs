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
  wpCacheTargets:new Map([[site,{parent,root,order,mode:allowRocketPurge||'probe'}]]),
  sftpStage:{enabled:true,policies:new Map([[site,{}]]),scope:async()=>({site:actual,policy:{}}),target:()=>false},
  sftp:{stagingWpCache:async(s,phase)=>{seen.push([s,phase]);return phase==='probe'?{status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:true,wp_rocket_page_cache_state:'host_verified',elementor:true}:{status:'ELEMENTOR_CSS_REBUILD_VERIFIED'};}}
 });
 assert.equal((await make(false)('resolve_site',{site},read)).wordpress_cache_probe,undefined);
 assert.equal((await make('elementor_css')('resolve_site',{site},write)).capabilities.wp_rocket,'not_exposed');
 seen.length=0;
 assert.deepEqual((await make(false)('resolve_site',{site},write)).wordpress_cache_probe,{status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:true,wp_rocket_page_cache_state:'host_verified',elementor:true});
 await assert.rejects(make(false)('clear_staging_cache',{site,confirm_site:site},write),{code:'WP_CACHE_SCOPE_NOT_AUTHORIZED'});
 await assert.rejects(make('elementor_css')('clear_staging_cache',{site,confirm_site:parent},write),{code:'CONFIRM_EXACT_SITE'});
 await assert.rejects(make('elementor_css')('clear_staging_cache',{site,confirm_site:site},read),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(make('elementor_css',{...mapping,root:root+'2'})('clear_staging_cache',{site,confirm_site:site},write),{code:'WP_CACHE_SCOPE_NOT_AUTHORIZED'});
 assert.deepEqual(seen,[[site,'probe']]);
 await assert.rejects(make('rocket_page')('clear_staging_cache',{site,confirm_site:site},write),{code:'WP_CACHE_SCOPE_NOT_AUTHORIZED'});
 assert.equal((await make('elementor_css')('clear_staging_cache',{site,confirm_site:site},write)).scope,'elementor_generated_files');
 assert.deepEqual(seen,[[site,'probe'],[site,'elementor_css']]);
});
test('fixed commands fail closed on configurable injections; scope Elementor to guarded generation without the broad clear event',()=>{
 const probe=wpStagingCommand(site,root,'probe').command;
 assert.throws(()=>wpStagingCommand(site,root,'rocket_page'),{code:'UNSUPPORTED_WP_CACHE_PHASE'});
 assert.match(probe,/is_multisite/);
 assert.match(probe,/wp-rocket\/wp-rocket.php/);
 assert.doesNotMatch(probe,/rocket_clean_files\(\[|flush-css|wp cache flush/);
 const elem=wpStagingCommand(site,root,'elementor_css').command;
 assert.match(elem,/->generate_css\(\)/);
 assert.match(elem,/HMP_TARGET_DATABASE_UNVERIFIED/);
 assert.match(elem,/HMP_ELEMENTOR_CALLBACKS_UNVERIFIED/);
 assert.match(elem,/HMP_ELEMENTOR_UNSAFE_CSS_TREE/);
 assert.match(elem,/HMP_ELEMENTOR_UNEXPECTED_CACHE_EVENT/);
 assert.match(elem,/while \(time\(\)<=\$latest && hrtime\(true\)<\$deadline\)/);
 assert.ok(elem.indexOf('HMP_ELEMENTOR_CSS_BASELINE_BUSY')<elem.indexOf('->generate_css()'));
 assert.match(elem,/is_writable\(\$css/);
 assert.match(elem,/foreach \(\$expected as \$name\)/);
 assert.match(elem,/HMP_ELEMENTOR_CSS_WRITE_NOT_VERIFIED/);
 assert.doesNotMatch(elem,/unknown_clear_hooks>0|remove_action|remove_all_filters|--skip-plugins/);
 assert.match(probe,/--skip-themes/);
 assert.doesNotMatch(elem,/--skip-themes|--network|flush_css|->clear_cache|rocket_clean_files\(\[/);
 assert.throws(()=>wpStagingCommand(site,root,'any'),{code:'UNSUPPORTED_WP_CACHE_PHASE'});
 assert.throws(()=>wpStagingCommand("foo\';evil.test",root,'probe'),{code:'INVALID_DOMAIN'});
 assert.throws(()=>wpStagingCommand(site,root+';bad','probe'),{code:'UNVERIFIED_PROVIDER_ROOT'});
});
test('do not claim a purge if the SSH process or receipt is wrong',async()=>{
 const result='HMP_CACHE_RECEIPT:{"phase":"elementor_css","before":32,"after":43,"rebuilt":31,"global_flush":false}';
 const client=(data,code,err='')=>({exec(_cmd,cb){
  const ch=new EventEmitter();ch.stderr=new EventEmitter();ch.close=()=>{};
  cb(null,ch);queueMicrotask(()=>{ch.emit('data',Buffer.from(data));ch.stderr.emit('data',Buffer.from(err));ch.emit('close',code);});
 }});
 assert.equal(parseWpCacheReceipt(await execFixedWp(client(result,0),'fixed'),'elementor_css').status,'ELEMENTOR_CSS_REBUILD_VERIFIED');
 assert.throws(()=>parseWpCacheReceipt(result+'\n'+result,'elementor_css'),{code:'WP_CACHE_RECEIPT_MISSING'});
 assert.throws(()=>parseWpCacheReceipt(result,'probe'),{code:'WP_CACHE_OUTPUT_INVALID'});
 assert.deepEqual(parseWpCacheReceipt('HMP_CACHE_RECEIPT:{"phase":"probe","rocket":true,"rocket_status":"directory_absent","elementor":true,"rocket_clear_hook":true,"other_clear_hooks":0,"generate_blocked":false}','probe'),
  {status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:true,wp_rocket_cache_root_verified:false,wp_rocket_page_cache_state:'directory_absent',elementor:true,elementor_rocket_clear_hook:true,elementor_other_clear_hooks:0,elementor_generate_callbacks_blocked:false});
 assert.equal(parseWpCacheReceipt('HMP_CACHE_RECEIPT:{"phase":"elementor_css","before":32,"after":32,"rebuilt":29,"global_flush":false}','elementor_css').status,'ELEMENTOR_CSS_REBUILD_VERIFIED');
 assert.throws(()=>parseWpCacheReceipt('HMP_CACHE_RECEIPT:{"phase":"elementor_css","before":32,"after":31,"rebuilt":32,"global_flush":false}','elementor_css'),{code:'WP_CACHE_OUTPUT_INVALID'});
 assert.equal(await execFixedWp(client(result,0,'warning'.repeat(2048)),'fixed'),result);
 await assert.rejects(execFixedWp(client(result,1),'fixed'),{code:'WP_CACHE_COMMAND_NOT_VERIFIED'});
 await assert.rejects(execFixedWp(client('',1,'Error: HMP_TARGET_UNVERIFIED\nSECRET'),'fixed'),{code:'HMP_TARGET_UNVERIFIED'});
 await assert.rejects(execFixedWp(client('a'.repeat(16385),0),'fixed'),{code:'WP_CACHE_STDOUT_LIMIT'});
});
