import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {stagingPolicies} from '../src/core.mjs';
import {sha} from '../src/security.mjs';
import {createStagingWordPressFiles,WP_FILE_TOOLS as T} from '../src/staging-wordpress-files.mjs';
import {handler,TOOLS} from '../src/server.mjs';

const parent='example.com',site='test.'+parent,other='preview.'+parent,account='u123',order=44;
const parentRoot='/home/'+account+'/domains/'+parent+'/public_html';
const rel='wp-content/themes/theme-a/style.css',plugin='wp-content/plugins/plugin-b/main.php';
const root=parentRoot+'/test',otherRoot=parentRoot+'/preview';
const original=Buffer.from('/* '+('x'.repeat(8188))+'é */\r\n.card{color:red}\n'+'/*'+'a'.repeat(120000)+'*/\n');
const updated=Buffer.from(original.toString().replace('.card{color:red}', '.card{color:blue}'));
const pluginOriginal=Buffer.from('<?php\n/* Plugin Name: Fixture */\nreturn true;\n');
const pluginUpdated=Buffer.from('<?php\n/* Plugin Name: Fixture */\nreturn false;\n');
const actor={subject:'fixture-owner',scopes:new Set(['hosting:read','hosting:stage'])};
const reader={...actor,scopes:new Set(['hosting:read'])};
const patch={site,path:rel,expected_sha256:sha(original),expected_after_sha256:sha(updated),edits:[{before:'.card{color:red}',after:'.card{color:blue}'}]};
const replacement={site,path:plugin,expected_sha256:sha(pluginOriginal),expected_after_sha256:sha(pluginUpdated),text:pluginUpdated.toString()};
const args=p=>({site:p.site,path:p.path,plan_id:p.plan_id,approval_sha256:p.approval_sha256});

function config(){
 const bindings=new Map([[site,{site,parent,account,order,root}],[other,{site:other,parent,account,order,root:otherRoot}]]);
 const policies=stagingPolicies([...bindings.values()].map(b=>({site:b.site,parent:b.parent,root:b.root,prefixes:['hmp-file-lifecycle'],allowCreate:true,allowCache:false})));
 return {bindings,policies,orders:[order]};
}
async function fixture(t){
 const stateDir=await fs.mkdtemp(path.join(os.tmpdir(),'wp-files-'));
 t.after(()=>fs.rm(stateDir,{recursive:true,force:true}));
 const trace=[],files=new Map(),dirs=new Map(),aliases=new Map();
 let clock=1,fail=false,drift=false;
 const record=(data,mode=0o644)=>({data:Buffer.from(data),mode,mtime:++clock});
 for(const r of [root,otherRoot]){
  for(const [suffix,mode] of [['',0o755],['/hmp-file-lifecycle',0o700],['/wp-content',0o755],['/wp-content/themes',0o755],['/wp-content/themes/theme-a',0o755],['/wp-content/plugins',0o755],['/wp-content/plugins/plugin-b',0o755],['/wp-content/plugins/vendor',0o755]])dirs.set(r+suffix,mode);
  files.set(r+'/'+rel,record(original));files.set(r+'/'+plugin,record(pluginOriginal));
  files.set(r+'/wp-content/themes/theme-a/tokens.scss',record('$gap: 12px;\n.card { gap: $gap; }\n'));
  files.set(r+'/wp-content/plugins/plugin-b/icon.svg',record('<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>'));
  files.set(r+'/wp-content/plugins/plugin-b/config.php',record('protected'));
  files.set(r+'/wp-content/plugins/plugin-b/photo.png',record('binary'));
  files.set(r+'/wp-content/plugins/plugin-b/.hidden.php',record('hidden'));
  files.set(r+'/wp-content/plugins/plugin-b/unsafe.php',record('unsafe',0o666));
  files.set(r+'/wp-content/plugins/plugin-b/empty.txt',record(''));
 }
 const gone=()=>Object.assign(Error('missing'),{code:2});
 const info=(d,mode)=>({uid:12345,gid:12345,mode,isDirectory:()=>d,isFile:()=>!d});
 const stat=p=>{const f=files.get(p);return dirs.has(p)?info(true,dirs.get(p)):f?{...info(false,f.mode),size:f.data.length,mtime:f.mtime}:null;};
 const s={
  lstat:(p,cb)=>stat(p)?cb(null,stat(p)):cb(gone()),
  realpath:(p,cb)=>cb(null,aliases.get(p)??p),
  readdir:(p,cb)=>{
   const entries=[...dirs.keys(),...files.keys()].filter(x=>x.startsWith(p+'/')&&!x.slice(p.length+1).includes('/'));
   cb(null,entries.map(x=>({filename:x.slice(p.length+1),attrs:stat(x)})));
  },
  open:(p,flags,...rest)=>{const cb=rest.pop();if(flags==='wx'){if(files.has(p))return cb(Error('exists'));files.set(p,record('',rest[0].mode));}
   else if(!files.has(p))return cb(gone());cb(null,p);},
  fstat:(p,cb)=>cb(null,stat(p)),close:(_p,cb)=>cb(),
  read:(p,b,off,n,pos,cb)=>{const source=files.get(p).data,k=Math.min(n,source.length-pos,16384);source.copy(b,off,pos,pos+k);cb(null,k);},
  write:(p,b,off,n,pos,cb)=>{const f=files.get(p);assert.equal(pos,f.data.length);f.data=Buffer.concat([f.data,b.subarray(off,off+n)]);cb();},
  fsetstat:(p,o,cb)=>{files.get(p).mode=o.mode;cb();},
  ext_openssh_fsync:(_p,cb)=>{trace.push('fsync');cb();},
  ext_openssh_rename:(from,to,cb)=>{trace.push('rename');if(fail)return cb(Error('uncertain'));files.set(to,files.get(from));files.delete(from);cb();},
  unlink:(p,cb)=>{trace.push('unlink');files.delete(p);cb();}
 };
 const c=config(),provider={resolve:async domain=>{
  const b=c.bindings.get(domain);assert.ok(b,'unexpected site resolution');
  return {domain,parent,account,order:drift?order+1:order,root:b.root,parentRoot,relativeRoot:b.root.slice(parentRoot.length+1),type:'wordpress'};
 }};
 const options={...c,provider,stateDir,enabled:true,transport:{withStagingSession:async(name,fn)=>{
  const b=c.bindings.get(name);assert.ok(b,'unexpected SFTP session');return fn(s,b.root);
 }}};
 const wpFiles=createStagingWordPressFiles([site,other],options);
 const invoke=handler({provider,storage:{apply:async()=>{throw Error('legacy route');}},policies:new Map(),exactThemeCssOwner:actor.subject,wpFiles});
 return {invoke,wpFiles,options,files,dirs,aliases,trace,stateDir,record,drift:()=>{drift=true},fail:()=>{fail=true}};
}
async function completeRead(f,site,path,expected){
 let offset=0,parts=[];do{
  const r=await f.invoke(T[1],{site,path,offset,expected_sha256:expected},reader);
  assert.equal(r.sha256,expected);assert.equal(sha(Buffer.from(r.content)),r.chunk_sha256);
  assert.equal(r.chunk_size_bytes,Buffer.byteLength(r.content));parts.push(Buffer.from(r.content));offset=r.next_offset;
 }while(offset!==null);
 return Buffer.concat(parts);
}

test('enrollment default off, approved mapping only, no production or duplicate or nested root',async t=>{
 const f=await fixture(t),o=f.options;
 assert.equal(createStagingWordPressFiles([],{}),undefined);
 assert.throws(()=>createStagingWordPressFiles([site],{...o,enabled:false}),{code:'WP_FILE_SITE_CONFIG_DISABLED'});
 for(const names of [[parent],[site,site],['test.other.example']])assert.throws(()=>createStagingWordPressFiles(names,o),{code:'INVALID_WP_FILE_SITE_CONFIG'});
 assert.throws(()=>createStagingWordPressFiles([site],{...o,orders:[]}),{code:'INVALID_WP_FILE_SITE_CONFIG'});
 const nested=root+'/nested',b=new Map(o.bindings),p=new Map(o.policies);
 b.set(site,{...b.get(site),root:nested});p.set(site,{...p.get(site),root:nested});
 assert.throws(()=>createStagingWordPressFiles([site],{...o,bindings:b,policies:p}),{code:'INVALID_WP_FILE_SITE_CONFIG'});
 assert.equal(TOOLS.filter(x=>T.includes(x.name)).length,7);
 const disabled=handler({provider:{},storage:{},policies:new Map(),exactThemeCssOwner:actor.subject});
 await assert.rejects(disabled(T[0],{site,directory:'wp-content/themes'},reader),{code:'WP_FILE_OWNER_NOT_AUTHORIZED'});
});
test('inventory both extension roots, pagination and exclusions, and independent site scope',async t=>{
 const f=await fixture(t);
 assert.deepEqual((await f.invoke(T[0],{site,directory:'wp-content/themes'},reader)).items.map(x=>x.name),['theme-a']);
 const themeFiles=(await f.invoke(T[0],{site,directory:'wp-content/themes/theme-a'},reader)).items.map(x=>x.name);
 assert.deepEqual(themeFiles,['style.css','tokens.scss']);
 const pluginFiles=(await f.invoke(T[0],{site,directory:'wp-content/plugins/plugin-b'},reader)).items.map(x=>x.name);
 assert.ok(pluginFiles.includes('icon.svg'));
 assert.deepEqual((await f.invoke(T[0],{site,directory:'wp-content/plugins'},reader)).items.map(x=>x.name),['plugin-b']);
 const page=await f.invoke(T[0],{site,directory:'wp-content/plugins/plugin-b',limit:1},reader);
 assert.equal(page.next_offset,1);assert.equal(page.total_eligible,3);assert.equal(page.items[0].name,'empty.txt');
 assert.equal((await f.invoke(T[0],{site:other,directory:'wp-content/plugins/plugin-b',offset:1},reader)).items[0].name,'icon.svg');
 assert.deepEqual(f.trace,[]);
});
test('generic segmented UTF-8 read, full digest pin, unicode boundary and empty file',async t=>{
 const f=await fixture(t);
 assert.ok(original.length>96*1024);
 const first=await f.invoke(T[1],{site,path:rel,offset:0},reader);
 assert.equal(first.next_offset,8191);assert.equal(first.sha256,sha(original));
 assert.deepEqual(await completeRead(f,site,rel,sha(original)),original);
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:8192,expected_sha256:sha(original)},reader),{code:'INVALID_WP_FILE_SEGMENT'});
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:8191},reader),{code:'INVALID_WP_FILE_SEGMENT'});
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:0,expected_sha256:'0'.repeat(64)},reader),{code:'BASELINE_DIGEST_MISMATCH'});
 assert.deepEqual(await completeRead(f,site,'wp-content/plugins/plugin-b/empty.txt',sha(Buffer.alloc(0))),Buffer.alloc(0));
 const svg=Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>');
 assert.deepEqual(await completeRead(f,site,'wp-content/plugins/plugin-b/icon.svg',sha(svg)),svg);
 const scss=Buffer.from('$gap: 12px;\n.card { gap: $gap; }\n');
 assert.deepEqual(await completeRead(f,site,'wp-content/themes/theme-a/tokens.scss',sha(scss)),scss);
});
test('large CSS patch and independent PHP replacement: both durable backups, serialized apply, exact readback and rollback',async t=>{
 const f=await fixture(t),p=await f.invoke(T[3],patch,actor),q=await f.invoke(T[2],replacement,actor);
 assert.equal(p.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');assert.equal(p.verified_edits,1);
 for(const [receipt,before,after] of [[p,original,updated],[q,pluginOriginal,pluginUpdated]]){
  assert.equal(receipt.backup_verified,true);assert.equal(receipt.website_changed,false);
  assert.equal(receipt.before_sha256,sha(before));assert.equal(receipt.after_sha256,sha(after));
  const j=path.join(f.stateDir,f.wpFiles.planPartition(site,receipt.path).name,receipt.plan_id);
  assert.deepEqual(await fs.readFile(path.join(j,'old.bin')),before);assert.deepEqual(await fs.readFile(path.join(j,'new.bin')),after);
  assert.equal((await fs.stat(path.join(j,'old.bin'))).mode&0o777,0o600);
 }
 assert.deepEqual(f.files.get(root+'/'+rel).data,original);assert.deepEqual(f.files.get(root+'/'+plugin).data,pluginOriginal);
 assert.deepEqual(f.trace,[]);
 for(const receipt of [p,q]){
  const a=await f.invoke(T[4],args(receipt),actor);
  assert.equal(a.status,'APPLIED_BYTES_AND_MODE_VERIFIED');assert.equal(a.sha256,receipt.after_sha256);
  assert.equal((await f.invoke(T[6],args(receipt),actor)).status,'applied');
 }
 assert.deepEqual(await completeRead(f,site,rel,sha(updated)),updated);assert.deepEqual(await completeRead(f,site,plugin,sha(pluginUpdated)),pluginUpdated);
 assert.deepEqual(f.files.get(otherRoot+'/'+rel).data,original);assert.deepEqual(f.files.get(otherRoot+'/'+plugin).data,pluginOriginal);
 await assert.rejects(f.invoke(T[4],args(p),actor),{code:'PLAN_NOT_PREPARED_OR_EXPIRED'});
 for(const receipt of [q,p]){
  assert.equal((await f.invoke(T[5],args(receipt),actor)).status,'ROLLED_BACK_VERIFIED');
  assert.equal((await f.invoke(T[6],args(receipt),actor)).status,'rolled_back');
 }
 assert.deepEqual(f.files.get(root+'/'+rel).data,original);assert.deepEqual(f.files.get(root+'/'+plugin).data,pluginOriginal);
 assert.equal(f.files.get(root+'/'+rel).mode,0o644);assert.equal(f.files.get(root+'/'+plugin).mode,0o644);
 assert.equal(f.trace.filter(x=>x==='rename').length,4);assert.ok(![...f.files.keys()].some(k=>k.includes('/.hmp-')));
});
test('all seven tools reject a non-owner; write routes require stage scope',async t=>{
 const f=await fixture(t),bad={...actor,subject:'not-owner'};
 for(const name of T)await assert.rejects(f.invoke(name,{},bad),{code:'WP_FILE_OWNER_NOT_AUTHORIZED'});
 for(const name of T.slice(2))await assert.rejects(f.invoke(name,{},reader),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(f.invoke(T[1],{site:parent,path:rel,offset:0},reader),{code:'WP_FILE_SITE_NOT_AUTHORIZED'});
 await assert.rejects(f.invoke(T[1],{site:'other.example.com',path:rel,offset:0},reader),{code:'WP_FILE_SITE_NOT_AUTHORIZED'});
});
test('reject protected paths, nontext, unsafe mode, aliases and mapping drift',async t=>{
 const f=await fixture(t);
 for(const rel of ['wp-config.php','wp-content/uploads/x.php','wp-includes/functions.php','wp-content/themes/../plugins/x.php','wp-content/plugins/plugin-b/config.php','wp-content/plugins/plugin-b/.hidden.php','wp-content/plugins/vendor/autoload.php','wp-content/plugins/plugin-b/photo.png','wp-content/plugins/plugin-b/auth.json','wp-content/plugins/plugin-b/token.json','wp-content/plugins/plugin-b/api-keys.json','wp-content/plugins/plugin-b/service-account.json','/wp-content/themes/theme-a/style.css']){
  await assert.rejects(f.invoke(T[1],{site,path:rel,offset:0},reader),e=>['PROTECTED_OR_UNSAFE_PATH','WP_SENSITIVE_PATH_NOT_ALLOWED','WP_EXTENSION_PATH_ONLY','WP_TEXT_FILE_ONLY','UNSUPPORTED_FILE_TYPE'].includes(e.code));
 }
 await assert.rejects(f.invoke(T[1],{site,path:'wp-content/plugins/plugin-b/unsafe.php',offset:0},reader),{code:'SFTP_UNSAFE_TARGET'});
 f.aliases.set(root+'/'+rel,parentRoot+'/'+rel);
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:0},reader),{code:'SFTP_UNSAFE_TARGET'});
 f.aliases.clear();f.aliases.set(root+'/wp-content/plugins/plugin-b',parentRoot+'/wp-content/plugins/plugin-b');
 await assert.rejects(f.invoke(T[0],{site,directory:'wp-content/plugins/plugin-b'},reader),{code:'EXTENSION_COMMENT_DIRECTORY_UNVERIFIED'});
 f.aliases.clear();f.drift();
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:0},reader),{code:'WP_FILE_SITE_MAPPING_CHANGED'});
 assert.deepEqual(f.trace,[]);
});
test('reject bad candidate digests, large payloads, nonunique or overlapping anchors and invalid UTF-8',async t=>{
 const f=await fixture(t);
 await assert.rejects(f.invoke(T[2],{...replacement,expected_after_sha256:'0'.repeat(64)},actor),{code:'WP_CANDIDATE_DIGEST_MISMATCH'});
 await assert.rejects(f.invoke(T[2],{...replacement,text:'x'.repeat(98305)},actor),{code:'WP_TEXT_PAYLOAD_LIMIT'});
 await assert.rejects(f.invoke(T[2],{...replacement,text:'\ud800'},actor),{code:'NOT_EXACT_UTF8'});
 await assert.rejects(f.invoke(T[3],{...patch,expected_sha256:'0'.repeat(64)},actor),{code:'BASELINE_DIGEST_MISMATCH'});
 await assert.rejects(f.invoke(T[3],{...patch,edits:[{before:'absent',after:'x'}]},actor),{code:'WP_PATCH_ANCHOR_NOT_UNIQUE'});
 await assert.rejects(f.invoke(T[3],{...patch,edits:[{before:'x',after:'y'}]},actor),{code:'WP_PATCH_ANCHOR_NOT_UNIQUE'});
 await assert.rejects(f.invoke(T[3],{...patch,edits:[...patch.edits,{before:'color:red',after:'color:green'}]},actor),{code:'WP_PATCH_OVERLAP'});
 await assert.rejects(f.invoke(T[3],{...patch,edits:[{before:'a'.repeat(65536),after:'b'}]},actor),{code:'INVALID_WP_PATCH'});
 await assert.rejects(f.invoke(T[3],{...patch,expected_after_sha256:'0'.repeat(64)},actor),{code:'WP_CANDIDATE_DIGEST_MISMATCH'});
 await assert.rejects(f.wpFiles.prepare(actor.subject,site,plugin,'create',pluginUpdated,sha(pluginOriginal)),{code:'WP_REPLACE_ONLY'});
 f.files.set(root+'/wp-content/plugins/plugin-b/empty.txt',f.record(Buffer.from([0xc3,0x28])));
 await assert.rejects(f.invoke(T[1],{site,path:'wp-content/plugins/plugin-b/empty.txt',offset:0},reader),{code:'NOT_EXACT_UTF8'});
 assert.deepEqual(f.trace,[]);
});
test('plan is bound to site, path, digest and owner; stale baseline or uncertain rename fails closed',async t=>{
 const f=await fixture(t),p=await f.invoke(T[3],patch,actor),a=args(p);
 await assert.rejects(f.invoke(T[4],{...a,approval_sha256:'0'.repeat(64)},actor),{code:'EXACT_PLAN_APPROVAL_REQUIRED'});
 await assert.rejects(f.invoke(T[4],{...a,path:plugin},actor),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 await assert.rejects(f.invoke(T[4],{...a,site:other},actor));
 await assert.rejects(f.invoke('apply_file_plan',a,actor),/legacy route/);
 const old=f.files.get(root+'/'+rel);f.files.set(root+'/'+rel,f.record('changed'));
 await assert.rejects(f.invoke(T[4],a,actor),{code:'BASELINE_CHANGED_AFTER_PLAN'});
 assert.deepEqual(f.trace,[]);f.files.set(root+'/'+rel,old);f.fail();
 await assert.rejects(f.invoke(T[4],a,actor),{code:'RECOVERY_REQUIRED_DO_NOT_RETRY'});
 assert.equal((await f.invoke(T[6],a,actor)).status,'recovery_required');
 assert.ok((await fs.readdir(f.stateDir)).some(n=>n.startsWith('lock-')));
 assert.deepEqual(f.files.get(root+'/'+rel).data,original);
 await assert.rejects(f.invoke(T[4],a,actor),{code:'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR'});
 assert.equal(f.trace.filter(x=>x==='rename').length,1);
});
test('per-site journal quota fails closed and does not block a different enrolled site',async t=>{
 const f=await fixture(t);
 for(let i=0;i<8;i++)await f.invoke(T[2],replacement,actor);
 await assert.rejects(f.invoke(T[2],replacement,actor),{code:'STAGING_COPY_PLAN_STORAGE_LIMIT'});
 assert.equal((await f.invoke(T[2],{...replacement,site:other},actor)).website_changed,false);
 assert.deepEqual(f.trace,[]);
});

test('complete 89 KiB replacement, limit rejection and exact rollback conflict',async t=>{
 const f=await fixture(t),before=Buffer.from('/*'+'b'.repeat(90000)+'*/'),after=Buffer.from(before.toString()+'\nbody{color:blue}');
 f.files.set(root+'/'+rel,f.record(before));
 const p=await f.invoke(T[2],{site,path:rel,expected_sha256:sha(before),expected_after_sha256:sha(after),text:after.toString()},actor);
 await f.invoke(T[4],args(p),actor);
 assert.deepEqual(await completeRead(f,site,rel,sha(after)),after);
 f.files.set(root+'/'+rel,f.record('external edit'));
 await assert.rejects(f.invoke(T[5],args(p),actor),{code:'ROLLBACK_CONFLICT'});
 assert.equal(f.files.get(root+'/'+rel).data.toString(),'external edit');
 f.files.set(root+'/'+rel,f.record(Buffer.alloc(1024*1024+1,97)));
 await assert.rejects(f.invoke(T[1],{site,path:rel,offset:0},reader),{code:'SFTP_UNSAFE_TARGET'});
});

// Synthetic SFTP and local private journal only: this proves byte-level
// lifecycle compatibility, not syntax or executable behavior of these formats.
test('every advertised additional text format supports exact replace, verify and rollback',async t=>{
 const formats=['js','mjs','cjs','ts','tsx','jsx','html','htm','json','webmanifest','xml','svg','scss','sass','less','po','pot','twig','tpl','mustache','hbs','mdx','txt','md','map'];
 for(const ext of formats)await t.test(ext,async sub=>{
  const f=await fixture(sub);
  const target='wp-content/themes/theme-a/roundtrip.'+ext;
  const before=Buffer.from('\uFEFFfixture: '+ext+'\r\nUnicode: \u00e9 \u{1F680}\n');
  const after=Buffer.from(before.toString()+'updated\r\n');
  f.files.set(root+'/'+target,f.record(before));
  f.files.set(otherRoot+'/'+target,f.record(before));
  assert.deepEqual(await completeRead(f,site,target,sha(before)),before);
  const p=await f.invoke(T[2],{site,path:target,expected_sha256:sha(before),expected_after_sha256:sha(after),text:after.toString()},actor);
  assert.equal(p.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');
  assert.equal(p.backup_verified,true);
  assert.deepEqual(f.files.get(root+'/'+target).data,before);
  assert.deepEqual(f.trace,[]);
  const applied=await f.invoke(T[4],args(p),actor);
  assert.equal(applied.status,'APPLIED_BYTES_AND_MODE_VERIFIED');
  assert.equal(applied.sha256,sha(after));
  assert.deepEqual(await completeRead(f,site,target,sha(after)),after);
  assert.equal(f.files.get(root+'/'+target).mode,0o644);
  assert.equal((await f.invoke(T[6],args(p),actor)).status,'applied');
  assert.equal((await f.invoke(T[5],args(p),actor)).status,'ROLLED_BACK_VERIFIED');
  assert.deepEqual(await completeRead(f,site,target,sha(before)),before);
  assert.equal(f.files.get(root+'/'+target).mode,0o644);
  assert.equal((await f.invoke(T[6],args(p),actor)).status,'rolled_back');
  assert.deepEqual(f.files.get(otherRoot+'/'+target).data,before);
  assert.equal(f.trace.filter(x=>x==='rename').length,2);
  assert.ok(![...f.files.keys()].some(k=>k.includes('/.hmp-')));
 });
});
