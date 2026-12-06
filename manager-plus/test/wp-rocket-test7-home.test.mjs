import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {handler} from '../src/server.mjs';
import {ROCKET_TEST7,purgeTest7RocketHomeFiles} from '../src/wp-rocket-home-files.mjs';
const root='/home/u123/domains/concept-webactueel-7.com/public_html/test7';
const parent=root+'/wp-content/cache/wp-rocket/'+ROCKET_TEST7;
const html=parent+'/index-https.html',gzip=parent+'/index-https.html_gzip',other=parent+'/appointment/index-https.html';
function fixture({missing=false,redirect=false,failSecond=false}={}){
 const list=[root,root+'/wp-content',root+'/wp-content/cache',root+'/wp-content/cache/wp-rocket',parent,parent+'/appointment'];
 const db=new Map(list.map(p=>[p,{uid:1,mode:0o755,isDirectory:()=>true,isFile:()=>false}]));
 for(const p of [html,...(missing?[]:[gzip]),other])db.set(p,{uid:1,mode:0o644,mtime:2,size:1000,isDirectory:()=>false,isFile:()=>true});
 const removed=[];
 const s={lstat(p,cb){db.has(p)?cb(null,db.get(p)):cb(Object.assign(Error('missing'),{code:2}))},realpath(p,cb){cb(null,redirect&&p===parent?p+'/redirected':p)},unlink(p,cb){if(failSecond&&p===gzip)return cb(Error('uncertain'));removed.push(p);db.delete(p);cb(null);}};
 return {s,db,removed};
}
test('remove the two exact generated files only, not other pages, and verify absence',async()=>{
 const {s,db,removed}=fixture();
 assert.equal((await purgeTest7RocketHomeFiles(s,root)).generated_files_removed,2);
 assert.deepEqual(removed,[html,gzip]);assert.ok(db.has(other));
});
test('reject wrong domain or untrusted path, and require both starting files before mutation',async()=>{
 for(const [options,target,code] of [[{},root.slice(0,-5),'ROCKET_TEST7_ROOT_UNVERIFIED'],[{missing:true},root,'ROCKET_HOME_BASELINE_MISSING'],[{redirect:true},root,'ROCKET_TEST7_PATH_UNVERIFIED']]){
  const {s,removed}=fixture(options); await assert.rejects(purgeTest7RocketHomeFiles(s,target),{code});assert.deepEqual(removed,[]);
 }
});
test('uncertain second mutation is never reported as success or replayed',async()=>{
 const {s,removed,db}=fixture({failSecond:true});
 await assert.rejects(purgeTest7RocketHomeFiles(s,root),{code:'ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY'});
 assert.deepEqual(removed,[html]); assert.ok(db.has(gzip)&&db.has(other));
});
test('MCP tool requires staging scope and exact test7 confirmation',async()=>{
 let calls=0; const h=handler({sftp:{purgeTest7RocketHome:async()=>++calls},policies:new Map()});
 const args={site:ROCKET_TEST7,confirm_site:ROCKET_TEST7}, owner={scopes:new Set(['hosting:read','hosting:stage'])};
 await assert.rejects(h('clear_test7_wp_rocket_home',args,{scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(h('clear_test7_wp_rocket_home',{...args,confirm_site:'concept-webactueel-7.com'},owner),{code:'CONFIRM_EXACT_SITE'});
 assert.equal(calls,0);
 assert.equal(await h('clear_test7_wp_rocket_home',args,owner),1);
});

test('the cache-only binding does not add generic file access and requires provider identity and active WP Rocket before dialing',async()=>{
 const {createSftpReader}=await import('../src/sftp-read.mjs');
 const old='test.concept-webactueel-7.com',parentDomain='concept-webactueel-7.com';
 const account='u123',order=11;
 const bindings=new Map([[old,{parent:parentDomain,order,account,root:root.slice(0,-1)}]]);
 let dials=0; const make=(mapping,cache={cache_plugins:[]})=>createSftpReader({
  bindings,rocketTest7Enabled:true,provider:{resolve:async()=>mapping,inspectCache:async()=>cache},
  clientFactory:()=>{dials++;throw Error('Unexpected dial');}
 });
 const id={domain:ROCKET_TEST7,parent:parentDomain,root,order,account,relativeRoot:'test7',type:'wordpress'};
 const reader=make(id);
 assert.equal(reader.configured(ROCKET_TEST7),false);
 await assert.rejects(reader.purgeTest7RocketHome(old),{code:'ROCKET_TEST7_NOT_AUTHORIZED_OR_ALREADY_ATTEMPTED'});
 await assert.rejects(reader.purgeTest7RocketHome(ROCKET_TEST7),{code:'ROCKET_TEST7_NOT_ACTIVE'});
 await assert.rejects(make({...id,root:root+'2'}).purgeTest7RocketHome(ROCKET_TEST7),{code:'SFTP_SCOPE_MISMATCH'});
 assert.equal(dials,0);
});

test('lost SSH acknowledgement after unlink needs reconciliation and cannot replay',async()=>{
 const {createSftpReader}=await import('../src/sftp-read.mjs');
 const old='test.concept-webactueel-7.com', parentDomain='concept-webactueel-7.com', account='u123',order=11;
 const conf={parent:parentDomain,order,account,root:root.slice(0,-1)};
 const identity={domain:ROCKET_TEST7,parent:parentDomain,root,order,account,relativeRoot:'test7',type:'wordpress'};
 const {s,db}=fixture();
 let attempts=0;
 const reader=createSftpReader({bindings:new Map([[old,conf]]),rocketTest7Enabled:true,
  provider:{resolve:async()=>identity,inspectCache:async()=>({cache_plugins:[{id:'wp-rocket',status:'active'}]})},clientFactory(){
   const ssh=new EventEmitter();
   ssh.connect=()=>queueMicrotask(()=>ssh.emit('ready'));ssh.destroy=()=>{};
   ssh.sftp=cb=>cb(null,{...s,unlink(p){attempts++;db.delete(p);ssh.emit('close');}});
   return ssh;
 }});
 await assert.rejects(reader.purgeTest7RocketHome(ROCKET_TEST7),{code:'ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY'});
 await assert.rejects(reader.purgeTest7RocketHome(ROCKET_TEST7),{code:'ROCKET_TEST7_NOT_AUTHORIZED_OR_ALREADY_ATTEMPTED'});
 assert.equal(attempts,1);assert.ok(!db.has(html)&&db.has(gzip)&&db.has(other));
});
