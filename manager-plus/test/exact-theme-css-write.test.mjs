import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {ExactStagingThemeCssStorage} from '../src/sftp-stage-storage.mjs';
import {createApprovedThemeCssWriter} from '../src/exact-theme-css-write.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {sha} from '../src/security.mjs';
import {handler} from '../src/server.mjs';

const parent='example.com',site='test.'+parent,account='u123',order=44;
const parentRoot='/home/'+account+'/domains/'+parent+'/public_html',root=parentRoot+'/test';
const rel='wp-content/themes/fixture/style.css',full=root+'/'+rel,priv=root+'/hmp-file-lifecycle';
const first=Buffer.from('/*'+'x'.repeat(89430)+'*/');
const second=Buffer.concat([first,Buffer.from('\n.fixture{min-width:0}\n')]);
const approval={site,path:rel,before_sha256:sha(first),after_sha256:sha(second)};
const actor={subject:'fixture-owner',scopes:new Set(['hosting:read','hosting:stage'])};
const input={site,path:rel,expected_sha256:sha(first),text:second.toString()};
const planArgs=p=>({site,path:rel,plan_id:p.plan_id,approval_sha256:p.approval_sha256});

async function fixture(t){
 const stateDir=await fs.mkdtemp(path.join(os.tmpdir(),'exact-css-write-'));
 t.after(()=>fs.rm(stateDir,{recursive:true,force:true}));
 const trace=[],files=new Map([[full,{data:Buffer.from(first),mode:0o644,mtime:1}]]);
 const dirs=new Map([[root,0o755],[priv,0o700],[root+'/wp-content',0o755],
  [root+'/wp-content/themes',0o755],[root+'/wp-content/themes/fixture',0o755]]);
 let clock=1,failRename=false,drift=false;
 const gone=()=>Object.assign(Error('missing'),{code:2});
 const info=(d,mode)=>({uid:12345,gid:12345,mode,isDirectory:()=>d,isFile:()=>!d});
 const stat=p=>{const f=files.get(p);return f?{...info(false,f.mode),size:f.data.length,mtime:f.mtime}:null;};
 const s={
  lstat:(p,cb)=>dirs.has(p)?cb(null,info(true,dirs.get(p))):files.has(p)?cb(null,stat(p)):cb(gone()),
  realpath:(p,cb)=>cb(null,p),
  open:(p,flags,...rest)=>{const cb=rest.pop();if(flags==='wx'){if(files.has(p))return cb(Error('exists'));files.set(p,{data:Buffer.alloc(0),mode:rest[0].mode,mtime:++clock});}
   else if(!files.has(p))return cb(gone());cb(null,p);},
  fstat:(p,cb)=>cb(null,stat(p)),close:(_p,cb)=>cb(),
  read:(p,b,off,n,pos,cb)=>{const source=files.get(p).data,k=Math.min(n,source.length-pos);source.copy(b,off,pos,pos+k);cb(null,k);},
  write:(p,b,off,n,pos,cb)=>{const f=files.get(p);assert.equal(pos,f.data.length);f.data=Buffer.concat([f.data,b.subarray(off,off+n)]);cb();},
  fsetstat:(p,o,cb)=>{files.get(p).mode=o.mode;cb();},
  ext_openssh_fsync:(_p,cb)=>{trace.push('fsync');cb();},
  ext_openssh_rename:(from,to,cb)=>{trace.push('rename');if(failRename)return cb(Error('uncertain rename'));files.set(to,files.get(from));files.delete(from);cb();},
  unlink:(p,cb)=>{files.delete(p);trace.push('unlink');cb();}
 };
 const provider={resolve:async domain=>({domain,parent,account,order:drift?order+1:order,root,parentRoot,relativeRoot:'test',type:'wordpress'})};
 const policies=stagingPolicies([{site,parent,root,prefixes:[rel],allowCreate:false,allowCache:false}]);
 const reader=new ExactStagingThemeCssStorage({pin:{site,parent,account,order,root,path:rel},
  provider,policies,stateDir,enabled:true,transport:{withStagingSession:async(name,fn)=>{assert.equal(name,site);return fn(s,root);}}});
 const writer=createApprovedThemeCssWriter(reader,approval);
 const storage={prepareText:async()=>{throw Error('ordinary route');},apply:async()=>{throw Error('ordinary route');}};
 const invoke=handler({provider,storage,policies:new Map(),exactThemeCss:reader,exactThemeCssOwner:actor.subject,exactThemeCssWrite:writer});
 return {stateDir,files,trace,reader,writer,invoke,stat:()=>stat(full),fail:()=>{failRename=true;},drift:()=>{drift=true;}};
}

test('disabled and malformed private approvals cannot create an active writer',()=>{
 assert.equal(createApprovedThemeCssWriter(undefined,null),undefined);
 assert.throws(()=>createApprovedThemeCssWriter(undefined,approval),{code:'EXACT_THEME_CSS_WRITE_CONFIG'});
});

test('one approved >64 KiB CSS replacement, durable private backup, segmented readback, rollback and no replay',async t=>{
 const f=await fixture(t);
 assert.ok(first.length>65536&&second.length<98304);
 const p=await f.invoke('prepare_text_change',input,actor);
 assert.equal(p.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.equal(p.backup_verified,true);assert.equal(p.website_changed,false);
 assert.equal(p.before_sha256,sha(first));assert.equal(p.after_sha256,sha(second));
 const journal=path.join(f.stateDir,f.writer.planPartition(site,rel).name,p.plan_id);
 assert.deepEqual(await fs.readFile(path.join(journal,'old.bin')),first);
 assert.deepEqual(await fs.readFile(path.join(journal,'new.bin')),second);
 assert.equal((await fs.stat(path.join(journal,'old.bin'))).mode&0o777,0o600);
 assert.deepEqual(f.files.get(full).data,first);assert.deepEqual(f.trace,[]);
 const args=planArgs(p);
 await assert.rejects(f.invoke('apply_file_plan',{...args,approval_sha256:'0'.repeat(64)},actor),{code:'EXACT_PLAN_APPROVAL_REQUIRED'});
 await assert.rejects(f.invoke('apply_file_plan',args,{...actor,subject:'different-owner'}),{code:'EXACT_THEME_CSS_WRITE_NOT_AUTHORIZED'});
 const a=await f.invoke('apply_file_plan',args,actor);
 assert.equal(a.status,'APPLIED_BYTES_AND_MODE_VERIFIED');assert.equal(a.sha256,sha(second));
 assert.deepEqual(f.files.get(full).data,second);assert.equal(f.stat().mode,0o644);
 let offset=0,chunks=[];while(offset!==null){
  const c=await f.reader.readSegment({site,path:rel,offset,expected_sha256:sha(second)});
  assert.equal(sha(Buffer.from(c.content)),c.chunk_sha256);chunks.push(Buffer.from(c.content));offset=c.next_offset;
 }
 assert.deepEqual(Buffer.concat(chunks),second);
 assert.equal((await f.invoke('file_plan_status',args,actor)).status,'applied');
 await assert.rejects(f.invoke('apply_file_plan',args,actor),{code:'PLAN_NOT_PREPARED_OR_EXPIRED'});
 const r=await f.invoke('rollback_file_plan',args,actor);
 assert.equal(r.status,'ROLLED_BACK_VERIFIED');assert.deepEqual(f.files.get(full).data,first);
 assert.equal(f.stat().mode,0o644);assert.equal(f.stat().uid,12345);assert.equal(f.stat().gid,12345);
 assert.equal((await f.invoke('file_plan_status',args,actor)).status,'rolled_back');
 assert.equal(f.files.size,1);assert.deepEqual(f.trace,['fsync','rename','fsync','rename']);
 assert.ok(!(await fs.readdir(f.stateDir)).some(n=>n.startsWith('lock-')));
});

test('deny mismatched hashes, oversized text, other paths, non-owner, missing stage scope and mapping drift',async t=>{
 const f=await fixture(t);
 for(const a of [{...approval,path:'wp-content/themes/other/style.css'},{...approval,site:parent},{...approval,after_sha256:approval.before_sha256}]){
  assert.throws(()=>createApprovedThemeCssWriter(f.reader,a),{code:'EXACT_THEME_CSS_WRITE_CONFIG'});
 }
 const disabled=handler({provider:{},storage:{},policies:new Map(),exactThemeCss:f.reader,exactThemeCssOwner:actor.subject});
 await assert.rejects(disabled('prepare_text_change',input,actor),{code:'EXACT_THEME_CSS_WRITE_NOT_AUTHORIZED'});
 await assert.rejects(f.invoke('prepare_text_change',input,{...actor,subject:'other'}),{code:'EXACT_THEME_CSS_WRITE_NOT_AUTHORIZED'});
 await assert.rejects(f.invoke('prepare_text_change',input,{...actor,scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(f.invoke('prepare_text_change',{...input,text:'not approved'},actor),{code:'EXACT_THEME_CSS_DIGEST_PAIR_NOT_APPROVED'});
 await assert.rejects(f.invoke('prepare_text_change',{...input,expected_sha256:'0'.repeat(64)},actor),{code:'EXACT_THEME_CSS_DIGEST_PAIR_NOT_APPROVED'});
 await assert.rejects(f.invoke('prepare_text_change',{...input,text:'x'.repeat(98305)},actor),{code:'EXACT_THEME_CSS_PAYLOAD_LIMIT'});
 await assert.rejects(f.invoke('prepare_text_change',{...input,text:'\ud800'},actor),{code:'NOT_EXACT_UTF8'});
 await assert.rejects(f.writer.prepareText(actor.subject,{...input,site:parent}),{code:'EXACT_THEME_CSS_SCOPE'});
 await assert.rejects(f.writer.prepareText(actor.subject,{...input,path:'wp-content/themes/other/style.css'}),{code:'EXACT_THEME_CSS_SCOPE'});
 await assert.rejects(f.writer.prepare(actor.subject,site,rel,'create',second,sha(first)),{code:'EXACT_THEME_CSS_REPLACE_ONLY'});
 await assert.rejects(f.invoke('prepare_text_change',{...input,site:parent},actor),/ordinary route/);
 await assert.rejects(f.invoke('prepare_text_change',{...input,path:'wp-content/themes/other/style.css'},actor),/ordinary route/);
 f.drift();
 await assert.rejects(f.invoke('prepare_text_change',input,actor),{code:'EXACT_THEME_CSS_SCOPE'});
 assert.deepEqual(f.files.get(full).data,first);assert.deepEqual(f.trace,[]);
});

test('stale baseline after preparation and ambiguous rename fail closed',async t=>{
 const f=await fixture(t);
 const p=await f.invoke('prepare_text_change',input,actor),args=planArgs(p);
 const original=f.files.get(full);
 f.files.set(full,{...original,data:Buffer.from('externally changed'),mtime:original.mtime+1});
 await assert.rejects(f.invoke('apply_file_plan',args,actor),{code:'BASELINE_CHANGED_AFTER_PLAN'});
 assert.equal(f.trace.length,0);
 f.files.set(full,original);f.fail();
 await assert.rejects(f.invoke('apply_file_plan',args,actor),{code:'RECOVERY_REQUIRED_DO_NOT_RETRY'});
 assert.equal((await f.invoke('file_plan_status',args,actor)).status,'recovery_required');
 assert.ok((await fs.readdir(f.stateDir)).some(n=>n.startsWith('lock-')));
 assert.deepEqual(f.files.get(full).data,first);assert.equal(f.files.size,1);
 await assert.rejects(f.invoke('apply_file_plan',args,actor),{code:'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR'});
 assert.equal(f.trace.filter(x=>x==='rename').length,1);
});
