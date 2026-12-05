import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {SftpStageStorage} from '../src/sftp-stage-storage.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {sha} from '../src/security.mjs';

const site='test.example.com',parent='example.com',parentRoot='/home/u123/domains/example.com/public_html';
const root=parentRoot+'/test',dir=root+'/hmp-file-lifecycle',rel='hmp-file-lifecycle/probe.css',full=root+'/'+rel;
const first=Buffer.from('.tps {color: green}\r\n'),second=Buffer.from('.tps {color: yellow}\n');
const who='qa-owner-remote';
async function fixture(t,{missingExtension=false,mode=0o700}={}){
 const stateDir=await fs.mkdtemp(path.join(os.tmpdir(),'sftp-stage-state-'));
 t.after(()=>fs.rm(stateDir,{recursive:true,force:true}));
 const files=new Map(),trace=[];
 const gone=()=>Object.assign(new Error('absent'),{code:2});
 let clock=42;
 const attrs=(d,m)=>({mode:m,uid:12345,gid:12345,isDirectory:()=>d,isFile:()=>!d});
 const last=p=>files.has(p)?{...attrs(false,0o600),size:files.get(p).b.length,mtime:files.get(p).time}:null;
 const ss={
  realpath:(p,cb)=>cb(null,p),
  lstat:(p,cb)=>p===root?cb(null,attrs(true,0o755)):p===dir?cb(null,attrs(true,mode)):files.has(p)?cb(null,last(p)):cb(gone()),
  open:(p,flags,...args)=>{const cb=args.pop();if(flags==='wx'){if(files.has(p))return cb(Error('exists'));files.set(p,{b:Buffer.alloc(0),time:++clock});}else if(!files.has(p))return cb(gone());cb(null,p);},
  fstat:(p,cb)=>cb(null,last(p)),
  close:(_p,cb)=>cb(),
  read:(p,b,off,n,pos,cb)=>{const source=files.get(p).b;const k=Math.min(n,source.length-pos);source.copy(b,off,pos,pos+k);cb(null,k);},
  write:(p,b,off,n,pos,cb)=>{const f=files.get(p);f.b=Buffer.concat([f.b.subarray(0,pos),b.subarray(off,off+n)]);cb();},
  ext_openssh_fsync:(_p,cb)=>{trace.push('fsync');cb();},
  ext_openssh_hardlink:(a,b,cb)=>{if(missingExtension||files.has(b))return cb(Error('unsupported or exists'));trace.push('link');files.set(b,files.get(a));cb();},
  ext_openssh_rename:(a,b,cb)=>{if(missingExtension)return cb(Error('unsupported'));trace.push('rename');files.set(b,files.get(a));files.delete(a);cb();},
  unlink:(p,cb)=>{trace.push('unlink');files.delete(p);cb();}
 };
 const provider={resolve:async name=>({domain:name,parent,order:44,account:'u123',root,parentRoot,relativeRoot:'test'})};
 const policies=stagingPolicies([{site,parent,root,prefixes:['hmp-file-lifecycle'],allowCreate:true,allowCache:false}]);
 const storage=new SftpStageStorage({provider,policies,stateDir,enabled:true,transport:{withStagingSession:async(name,fn)=>{assert.equal(name,site);return fn(ss,root);}},downloadHosts:['mock.example.test'],download:async()=>first});
 const args=plan=>({plan_id:plan.plan_id,approval_sha256:plan.approval_sha256,site,path:rel});
 return {files,trace,storage,args,stateDir};
}

test('staging lifecycle: attachment create, exact download, edit, restore, delete, restore without overwriting other files',async t=>{
 const f=await fixture(t),u=f.storage;
 const created=await u.prepareAttachment(who,{site,path:rel,operation:'create',file:{file_id:'test-fixture',download_url:'https://mock.example.test/example'}});
 assert.equal(f.files.size,0);
 await u.apply(who,f.args(created));
 assert.equal((await u.readText(site,rel)).content,first.toString());
 const revised=await u.prepareText(who,{site,path:rel,expected_sha256:sha(first),text:second.toString()});
 await assert.rejects(u.apply('other-owner',f.args(revised)),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 await u.apply(who,f.args(revised));
 assert.equal((await u.readText(site,rel)).sha256,sha(second));
 await u.rollback(who,f.args(revised));
 const removed=await u.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
 assert.equal(f.files.get(full).b.toString(),first.toString());
 assert.equal((await u.apply(who,f.args(removed))).status,'DELETED_BACKUP_RETAINED_VERIFIED');
 assert.equal(f.files.size,0);
 assert.equal((await u.rollback(who,f.args(removed))).status,'ROLLED_BACK_VERIFIED');
 assert.equal((await u.readText(site,rel)).sha256,sha(first));
 assert.deepEqual([...f.files.keys()],[full]);
 assert.ok(f.trace.includes('fsync'));assert.ok(f.trace.includes('link'));assert.ok(f.trace.includes('rename'));
});
test('unapproved paths, primary sites and non-private staging directories cannot write',async t=>{
 const f=await fixture(t,{mode:0o755});
 await assert.rejects(f.storage.prepare(who,parent,rel,'create',first),{code:'SFTP_LIFECYCLE_PATH_OR_SIZE'});
 await assert.rejects(f.storage.prepare(who,site,'hmp-file-lifecycle/wp-config.php','create',first),{code:'SFTP_LIFECYCLE_PATH_OR_SIZE'});
 await assert.rejects(f.storage.prepare(who,site,rel,'create',first),{code:'SFTP_STAGE_DIRECTORY_UNVERIFIED'});
 assert.equal(f.files.size,0);
});
test('an unsupported atomic extension does not downgrade to overwrite or leave an ordinary target',async t=>{
 const f=await fixture(t,{missingExtension:true});
 const p=await f.storage.prepare(who,site,rel,'create',first);
 await assert.rejects(f.storage.apply(who,f.args(p)),{code:'RECOVERY_REQUIRED_DO_NOT_RETRY'});
 assert.equal(f.files.size,0);
 assert.equal((await f.storage.status(who,f.args(p))).status,'recovery_required');
});
test('delete refuses a changed baseline and rollback refuses recreated files',async t=>{
 const f=await fixture(t),u=f.storage;
 f.files.set(full,{b:first,time:1});
 const del=await u.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
 f.files.set(full,{b:second,time:2});
 await assert.rejects(u.apply(who,f.args(del)),{code:'BASELINE_CHANGED_AFTER_PLAN'});
 f.files.set(full,{b:first,time:3});
 const d2=await u.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
 await u.apply(who,f.args(d2));
 f.files.set(full,{b:second,time:4});
 await assert.rejects(u.rollback(who,f.args(d2)),{code:'ROLLBACK_CONFLICT'});
 assert.equal(f.files.get(full).b.toString(),second.toString());
});
