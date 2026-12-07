import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import posix from 'node:path/posix';
import {tmpdir} from 'node:os';
import {ExtensionCommentStorage,ExactStagingThemeCssStorage} from '../src/sftp-stage-storage.mjs';
import {EXTENSION_BASELINE_FILES} from '../src/sftp-read.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {GateError,sha} from '../src/security.mjs';
import {HostingerProvider} from '../src/provider.mjs';
import {handler} from '../src/server.mjs';

const site='test.concept-webactueel-4.com',parent='concept-webactueel-4.com',account='u123',parentRoot='/home/u123/domains/'+parent+'/public_html',root=parentRoot+'/test';
const files=Object.keys(EXTENSION_BASELINE_FILES),who='owner',original=Buffer.from('safe fixture text\n');
const identity={domain:site,parent,account,root,parentRoot,relativeRoot:'test',type:'wordpress',order:10};

async function fixture(t,{privateMode=0o700,mode=0o644,exactPath,payload=original}={}){
 const targetFiles=exactPath?[exactPath]:files;
 const state=await fs.mkdtemp(posix.join(tmpdir(),'hmp-ext-comment-'));
 t.after(()=>fs.rm(state,{recursive:true,force:true}));
 const table=new Map(),writes=[];let tick=10,active=false;
 const dir=p=>table.set(p,{dir:true,mode:p.endsWith('/hmp-file-lifecycle')?privateMode:0o755,uid:41,gid:41,time:1});
 dir(root);dir(root+'/hmp-file-lifecycle');
 for(const rel of targetFiles){let current=root;for(const part of rel.split('/').slice(0,-1)){current+='/'+part;dir(current);}table.set(root+'/'+rel,{bytes:Buffer.from(payload),dir:false,mode,uid:41,gid:41,time:tick++});}
 const get=p=>{if(!table.has(p))throw Object.assign(new Error('missing'),{code:2});return table.get(p);};
 const attrs=f=>({mode:f.mode,uid:f.uid,gid:f.gid,size:f.bytes?.length??0,mtime:f.time,isFile:()=>!f.dir,isDirectory:()=>f.dir});
 const wrap=f=>(...a)=>{const cb=a.pop();try{cb(null,f(...a));}catch(e){cb(e);}};
 const wire={
  lstat:wrap(p=>attrs(get(p))),realpath:wrap(p=>{get(p);return p;}),
  open:wrap((p,m,o)=>{
   if(m==='wx'){assert.ok(!table.has(p));assert.ok(p.startsWith(root+'/hmp-file-lifecycle/.hmp-extension-'));table.set(p,{dir:false,mode:o.mode,bytes:Buffer.alloc(0),uid:41,gid:41,time:tick++});}
   else assert.equal(m,'r');
   get(p);return p;
  }),
  fstat:wrap(p=>attrs(get(p))),close:wrap(()=>{}),
  fsetstat:wrap((p,a)=>{assert.equal(a.mode,0o644);get(p).mode=a.mode;}),
  read:wrap((p,b,off,n,pos)=>get(p).bytes.copy(b,off,pos,pos+n)),
  write:wrap((p,b,off,n,pos)=>{const x=get(p);x.bytes=Buffer.concat([x.bytes.subarray(0,pos),b.subarray(off,off+n)]);x.time=tick++;}),
  ext_openssh_fsync:wrap(()=>{}),
  ext_openssh_rename:wrap((a,b)=>{assert.ok(targetFiles.some(f=>root+'/'+f===b));const x=get(a);writes.push(b);table.set(b,x);table.delete(a);}),
  unlink:wrap(p=>{assert.ok(p.includes('/.hmp-extension-'));table.delete(p);})
 };
 const provider={resolve:async()=>identity,checkInactiveExtension:async()=>{if(active)throw new GateError('EXTENSION_STATUS_NOT_VERIFIED');}};
 const opts={transport:{withStagingSession:async(s,fn)=>{assert.equal(s,site);return fn(wire,root);}},provider,enabled:true,stateDir:state,policies:stagingPolicies([{site,parent,root,prefixes:targetFiles,allowCreate:false,allowCache:false}])};
 const storage=exactPath?new ExactStagingThemeCssStorage({...opts,pin:{site,parent,account,root,order:10,path:exactPath}}):new ExtensionCommentStorage(opts);
 const prepare=path=>storage.prepareComment(who,{site,path,expected_sha256:sha(original)});
 const approval=p=>({site,path:p.path,plan_id:p.plan_id,approval_sha256:p.approval_sha256});
 return {storage,prepare,approval,writes,table,state,activate:()=>{active=true;}};
}
test('both original files retain exact bytes, mode and ownership after one fixed comment and a durable rollback',async t=>{
 const f=await fixture(t);
 for(const [i,path] of files.entries()){
  const p=await f.prepare(path);
  assert.equal(p.before_sha256,sha(original));assert.equal(f.writes.length,i*2);
  assert.equal((await fs.readFile(posix.join(f.state,p.plan_id,'old.bin'))).equals(original),true);
  const proof=await f.storage.applyComment(who,f.approval(p));assert.equal(proof.sha256,p.after_sha256);
  const actual=f.table.get(root+'/'+path);
  assert.equal(actual.bytes.toString(),original.toString()+(i===0?'/* HMP stagingproef */\n':'HMP stagingproef\n'));
  assert.equal(actual.mode,0o644);
  const r=await f.storage.restoreComment(who,f.approval(p));
  assert.equal(r.restored_sha256,sha(original));assert.equal(r.owner_and_group_preserved,true);
  const after=f.table.get(root+'/'+path);
  assert.equal(after.bytes.equals(original),true);assert.equal(after.mode,0o644);assert.equal(after.uid,41);assert.equal(after.gid,41);
 }
 assert.equal(f.writes.length,4);
 assert.equal([...f.table.keys()].some(x=>x.includes('/.hmp-extension-')),false);
});
test('block wrong paths, changed original, active extensions, and an unprivate scratch directory',async t=>{
 const f=await fixture(t);
 await assert.rejects(f.prepare('wp-content/plugins/plugin-check/plugin.php'),{code:'EXTENSION_COMMENT_PATH_NOT_ALLOWED'});
 const p=await f.prepare(files[0]);
 f.activate();
 await assert.rejects(f.storage.applyComment(who,f.approval(p)),{code:'EXTENSION_STATUS_NOT_VERIFIED'});
 assert.equal(f.writes.length,0);
 const g=await fixture(t);const q=await g.prepare(files[1]);g.table.get(root+'/'+files[1]).bytes=Buffer.from('unexpected');
 await assert.rejects(g.storage.applyComment(who,g.approval(q)),{code:'BASELINE_CHANGED_AFTER_PLAN'});assert.equal(g.writes.length,0);
 const bad=await fixture(t,{privateMode:0o755});await assert.rejects(bad.prepare(files[0]),{code:'SFTP_STAGE_DIRECTORY_UNVERIFIED'});
 const h=await fixture(t,{mode:0o664});await assert.rejects(h.prepare(files[0]),{code:'SFTP_UNSAFE_TARGET'});
});
test('restore can complete if an extension is activated after the approved apply',async t=>{
 const f=await fixture(t);const p=await f.prepare(files[0]);
 await f.storage.applyComment(who,f.approval(p));f.activate();
 assert.equal((await f.storage.restoreComment(who,f.approval(p))).restored_sha256,sha(original));
});
test('Hostinger inactivity check requires exact installation and explicitly inactive single target',async()=>{
 const p=new HostingerProvider({token:'not-a-real-token-000',orders:[10]});
 let status='inactive',calls=0;
 p.call=async route=>{
  calls++;if(route==='/wordpress/installations')return [{domain:site,username:account,directory:'',is_valid:true,id:'12',url:'https://'+site+'/'}];
  assert.equal(route,'/accounts/'+account+'/wordpress/12/themes');return [{name:'twentytwentyfive',status}];
 };
 await p.checkInactiveExtension(identity,'theme_css');assert.equal(calls,2);
 status='active';await assert.rejects(p.checkInactiveExtension(identity,'theme_css'),{code:'EXTENSION_STATUS_NOT_VERIFIED'});
 await assert.rejects(p.checkInactiveExtension({...identity,domain:parent},'theme_css'),{code:'CANARY_STAGING_ONLY'});
 const call=handler({storage:{},policies:new Map(),extensionComments:{}});
 await assert.rejects(call('prepare_staging_extension_comment',{},{subject:who,scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
});

const exactPath='wp-content/themes/staging-one-theme/style.css';
const head=Buffer.from('/* fixture étoile */\r\n');
const large=Buffer.concat([head,Buffer.from('a'.repeat(8191-head.length)+'é'),Buffer.alloc(89434-8193-2,32),Buffer.from('\r\n')]);

test('89,434-byte staging-only stylesheet: verify every segment, prepare, apply, read back and restore exactly',async t=>{
 assert.equal(large.length,89434);
 const f=await fixture(t,{exactPath,payload:large});
 const args={site,path:exactPath};
 let off=0,parts=[];
 do{
  const r=await f.storage.readSegment({...args,offset:off,...(off?{expected_sha256:sha(large)}:{})});
  const bytes=Buffer.from(r.content);
  assert.equal(r.sha256,sha(large));
  assert.equal(r.chunk_sha256,sha(bytes));
  assert.equal(r.chunk_size_bytes,bytes.length);
  assert.equal(r.size_bytes,89434);
  parts.push(bytes);off=r.next_offset;
 }while(off!==null);
 assert.deepEqual(Buffer.concat(parts),large);
 assert.ok(parts.length>1);
 const p=await f.storage.preparePinned(who,{...args,expected_sha256:sha(large)});
 assert.equal(f.writes.length,0);
 assert.deepEqual(await fs.readFile(posix.join(f.state,p.plan_id,'old.bin')),large);
 await assert.rejects(f.storage.apply('other-owner',f.approval(p)),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 const applied=await f.storage.apply(who,f.approval(p));assert.equal(applied.sha256,p.after_sha256);
 const temp=f.table.get(root+'/'+exactPath);
 assert.deepEqual(temp.bytes,Buffer.concat([large,Buffer.from('/* HMP exact staging CSS proof */\r\n')]));
 assert.equal(temp.mode,0o644);assert.equal(temp.uid,41);assert.equal(temp.gid,41);
 const reread=await f.storage.readSegment({...args,offset:0,expected_sha256:p.after_sha256});
 assert.equal(reread.size_bytes,temp.bytes.length);
 const restored=await f.storage.restorePinned(who,f.approval(p));
 assert.equal(restored.restored_sha256,sha(large));assert.equal(restored.restored_size_bytes,89434);
 const after=f.table.get(root+'/'+exactPath);
 assert.deepEqual(after.bytes,large);assert.equal(after.mode,0o644);assert.equal(after.uid,41);assert.equal(after.gid,41);
 assert.equal(f.writes.length,2);
 assert.equal([...f.table.keys()].some(x=>x.includes('/.hmp-extension-')),false);
});
test('exact route rejects wrong owner, wrong site/path, oversized CSS, and stale bytes',async t=>{
 const f=await fixture(t,{exactPath,payload:large});
 const args={site,path:exactPath,offset:0};
 await assert.rejects(f.storage.readSegment({...args,site:parent}),{code:'EXACT_THEME_CSS_SCOPE'});
 await assert.rejects(f.storage.readSegment({...args,path:'wp-content/themes/another/style.css'}),{code:'EXACT_THEME_CSS_SCOPE'});
 await assert.rejects(f.storage.readSegment({...args,offset:8192,expected_sha256:sha(large)}),{code:'EXACT_THEME_CSS_SEGMENT'});
 await assert.rejects(f.storage.readSegment({...args,offset:2}),{code:'EXACT_THEME_CSS_SEGMENT'});
 const action='read_staging_theme_css_segment', actor={subject:who,scopes:new Set(['hosting:read'])};
 await assert.rejects(handler({})(action,args,actor),{code:'EXACT_THEME_CSS_NOT_AUTHORIZED'});
 const call=handler({exactThemeCss:f.storage,exactThemeCssOwner:who});
 await assert.rejects(call(action,args,{...actor,subject:'other'}),{code:'EXACT_THEME_CSS_NOT_AUTHORIZED'});
 await assert.rejects(call('prepare_staging_theme_css_probe',{site,path:exactPath,expected_sha256:sha(large)},actor),{code:'INSUFFICIENT_SCOPE'});
 assert.equal((await call(action,args,actor)).size_bytes,89434);
 const p=await f.storage.preparePinned(who,{site,path:exactPath,expected_sha256:sha(large)});
 f.table.get(root+'/'+exactPath).bytes=Buffer.from(large);f.table.get(root+'/'+exactPath).bytes[11]^=1;
 await assert.rejects(f.storage.readSegment({...args,expected_sha256:sha(large)}),{code:'BASELINE_DIGEST_MISMATCH'});
 await assert.rejects(f.storage.apply(who,f.approval(p)),{code:'BASELINE_CHANGED_AFTER_PLAN'});
 assert.equal(f.writes.length,0);
 const largeFile=await fixture(t,{exactPath,payload:Buffer.alloc(96*1024+1,32)});
 await assert.rejects(largeFile.storage.readSegment(args),{code:'SFTP_UNSAFE_TARGET'});
});
