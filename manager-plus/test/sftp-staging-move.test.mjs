import test from 'node:test';
import assert from 'node:assert/strict';
import {lstat,mkdir,mkdtemp,readFile,readdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingMoveStorage} from '../src/sftp-stage-storage.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {handler} from '../src/server.mjs';
import {GateError,sha} from '../src/security.mjs';

const site='test.concept-webactueel-4.com',parent='concept-webactueel-4.com';
const parentRoot='/home/u123/domains/'+parent+'/public_html',root=parentRoot+'/test';
const folder='hmp-file-lifecycle',from=folder+'/draft.css',to=folder+'/move-review/final.css';
const identity={domain:site,parent,root,parentRoot,relativeRoot:'test',type:'wordpress',account:'u123',order:10};
const source=Buffer.from('.synthetic { color: teal }\n'),owner='user-fixture';
const args={site,from_path:from,to_path:to,expected_sha256:sha(source)};
const accept=p=>({site,from_path:p.from_path,to_path:p.to_path,plan_id:p.plan_id,approval_sha256:p.approval_sha256});
async function fixture(t,{subdir=true,failAfterRename=false}={}){
 const stateDir=await mkdtemp(join(tmpdir(),'hmp-move-journal-'));
 t.after(()=>rm(stateDir,{recursive:true,force:true}));
 let clock=17;const fs=new Map();
 const dir=(path,mode=0o700)=>fs.set(path,{mode,isDir:true,uid:41,gid:42,mtime:7});
 dir(root,0o755);dir(root+'/'+folder);if(subdir)dir(root+'/'+folder+'/move-review');
 const file=(path,bytes)=>fs.set(root+'/'+path,{mode:0o600,isDir:false,uid:41,gid:42,mtime:8,bytes});
 file(from,source);
 const get=p=>{if(!fs.has(p))throw Object.assign(Error('not found'),{code:2});return fs.get(p);};
 const stat=f=>({...f,size:f.bytes?.length??0,isFile:()=>!f.isDir,isDirectory:()=>f.isDir});
 const wrap=f=>(...a)=>{const cb=a.pop();try{cb(null,f(...a));}catch(e){cb(e);}};
 const mutations=[];
 const wire={
  lstat:wrap(p=>stat(get(p))),realpath:wrap(p=>{get(p);return p;}),
  open:wrap((p,flags)=>{assert.equal(flags,'r');get(p);return p;}),fstat:wrap(p=>stat(get(p))),
  read:wrap((p,b,off,n,pos)=>get(p).bytes.copy(b,off,pos,pos+n)),close:wrap(()=>{}),
  rename:wrap((a,b)=>{if(fs.has(b))throw new Error('no overwrite');const x=get(a);mutations.push([a,b]);fs.set(b,x);fs.delete(a);if(failAfterRename)throw Error('ack lost');})
 };
 const storage=new StagingMoveStorage({transport:{withStagingSession:async(s,fn)=>{assert.equal(s,site);return fn(wire,root);}},provider:{resolve:async()=>identity},enabled:true,stateDir,now:()=>clock,
   policies:stagingPolicies([{site,parent,root,prefixes:[folder],allowCreate:false,allowCache:false}])});
 return {storage,stateDir,fs,file,mutations,advance:n=>clock+=n};
}
test('approved stages may move within the managed tree then restore unchanged complete bytes and modes',async t=>{
 const f=await fixture(t);
 const p=await f.storage.prepareMove(owner,args);assert.equal(p.status,'MOVE_PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.equal(f.mutations.length,0);
 assert.deepEqual(await readFile(join(f.stateDir,p.plan_id,'old.bin')),source);
 assert.equal((await lstat(join(f.stateDir,p.plan_id,'old.bin'))).mode&0o777,0o600);
 const a=accept(p);
 await assert.rejects(f.storage.turnMove('different-owner',a,false),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 await assert.rejects(f.storage.turnMove(owner,{...a,to_path:folder+'/other.css'},false),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 const r=await f.storage.turnMove(owner,a,false);
 assert.equal(r.status,'STAGING_MOVE_VERIFIED');assert.equal(r.sha256,sha(source));
 assert.equal(f.fs.has(root+'/'+from),false);
 assert.deepEqual(f.fs.get(root+'/'+to),{mode:0o600,isDir:false,uid:41,gid:42,mtime:8,bytes:source});
 await assert.rejects(f.storage.turnMove(owner,a,false),{code:'MOVE_PLAN_INVALID_STATE'});
 const rr=await f.storage.turnMove(owner,a,true);
 assert.equal(rr.status,'STAGING_MOVE_RESTORED');
 assert.deepEqual(f.fs.get(root+'/'+from).bytes,source);assert.equal(f.fs.has(root+'/'+to),false);
 assert.deepEqual(f.mutations,[[root+'/'+from,root+'/'+to],[root+'/'+to,root+'/'+from]]);
});
test('same-directory rename works and an occupied destination never gets replaced',async t=>{
 const f=await fixture(t);const alternate=folder+'/final.css';const p=await f.storage.prepareMove(owner,{...args,to_path:alternate});
 f.file(alternate,Buffer.from('existing'));
 await assert.rejects(f.storage.turnMove(owner,accept(p),false),{code:'MOVE_PLAN_BASELINE_OR_DESTINATION_CHANGED'});
 assert.equal(f.mutations.length,0);
 assert.equal(f.fs.get(root+'/'+alternate).bytes.toString(),'existing');
 f.fs.delete(root+'/'+alternate);
 assert.equal((await f.storage.turnMove(owner,accept(p),false)).to_path,alternate);
 assert.equal((await f.storage.turnMove(owner,accept(p),true)).to_path,from);
});
test('invalid scope and missing directories or unapproved types are refused with no remote writes',async t=>{
 const f=await fixture(t,{subdir:false});
 for(const delta of [{site:parent},{to_path:folder+'/other.txt'},{to_path:'wp-content/themes/theme/style.css'},{to_path:from},{from_path:folder+'/a.php'}])
  await assert.rejects(f.storage.prepareMove(owner,{...args,...delta}),{code:'MOVE_PLAN_PATH_NOT_AUTHORIZED'});
 await assert.rejects(f.storage.prepareMove(owner,args),{code:'MOVE_PLAN_DIRECTORY_NOT_PRIVATE'});
 assert.equal(f.mutations.length,0);assert.deepEqual(await readdir(f.stateDir),[]);
 const actor={subject:owner,scopes:new Set(['hosting:read'])};
 await assert.rejects(handler({})('prepare_staging_move',args,actor),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(handler({})('prepare_staging_move',args,{...actor,scopes:new Set(['hosting:read','hosting:stage'])}),{code:'STAGING_MOVE_NOT_ENABLED'});
});
test('ambiguous rename outcome retains private original and disables further writes to the staging site',async t=>{
 const f=await fixture(t,{failAfterRename:true});const p=await f.storage.prepareMove(owner,args);
 await assert.rejects(f.storage.turnMove(owner,accept(p),false),{code:'RECOVERY_REQUIRED_DO_NOT_RETRY'});
 assert.deepEqual(await readFile(join(f.stateDir,p.plan_id,'old.bin')),source);
 assert.deepEqual(JSON.parse(await readFile(join(f.stateDir,p.plan_id,'state.json'),'utf8')),{status:'recovery_required'});
 await assert.rejects(f.storage.turnMove(owner,accept(p),true),{code:'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR'});
 assert.equal(f.mutations.length,1);
});

test('expired approval is refused even when the exact paths and digest are unchanged',async t=>{
 const f=await fixture(t);const p=await f.storage.prepareMove(owner,args);
 f.advance(3600001);
 await assert.rejects(f.storage.turnMove(owner,accept(p),false),{code:'MOVE_PLAN_INVALID_STATE'});
 assert.equal(f.mutations.length,0);
});

test('a full shared journal reclaims a completed create for a move and preserves active recovery records',async t=>{
 const f=await fixture(t);
 const at=id=>join(f.stateDir,id);
 const archive=id=>join(f.stateDir,'archive-rolled-back',id);
 const ids=Array.from({length:32},(_,i)=>'ba5e0000-0000-0000-0000-'+String(i).padStart(12,'0'));
 const receipt=async(id,status,digest=sha(source))=>{
  const dir=at(id);await mkdir(dir,{mode:0o700});
  const p={schema:1,id,site,path:folder+'/probe.css',subject:sha(owner),target:sha('synthetic mapping'),
    operation:'create',before:null,after:{sha256:digest,size:source.length},created_at:1,expires_at:3600001};
  const raw=Buffer.from(JSON.stringify(p));
  await writeFile(join(dir,'plan.json'),raw,{mode:0o600});
  await writeFile(join(dir,'state.json'),JSON.stringify({status}),{mode:0o600});
  await writeFile(join(dir,'new.bin'),source,{mode:0o600});
  return raw;
 };
 const completed=await receipt(ids[0],'rolled_back');
 await receipt(ids[1],'applied');await receipt(ids[2],'recovery_required');await receipt(ids[3],'prepared');
 await receipt(ids[4],'rolled_back','0'.repeat(64));
 for(const id of ids.slice(5))await mkdir(at(id),{mode:0o700});
 const p=await f.storage.prepareMove(owner,args);
 assert.equal(p.status,'MOVE_PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.equal(f.mutations.length,0);
 assert.deepEqual(await readFile(join(archive(ids[0]),'plan.json')),completed);
 assert.deepEqual(await readFile(join(archive(ids[0]),'new.bin')),source);
 for(const id of ids.slice(1))assert.ok((await lstat(at(id))).isDirectory());
 assert.deepEqual(await readdir(join(f.stateDir,'archive-rolled-back')),[ids[0]]);
 assert.equal((await f.storage.turnMove(owner,accept(p),false)).status,'STAGING_MOVE_VERIFIED');
 assert.equal((await f.storage.turnMove(owner,accept(p),true)).status,'STAGING_MOVE_RESTORED');
 const originalMove=await readFile(join(at(p.plan_id),'plan.json'));
 const second=await f.storage.prepareMove(owner,args);
 assert.equal(second.status,'MOVE_PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.deepEqual(await readFile(join(archive(p.plan_id),'plan.json')),originalMove);
 assert.deepEqual(await readFile(join(archive(p.plan_id),'old.bin')),source);
 await assert.rejects(f.storage.turnMove(owner,accept(p),false),{code:'MOVE_PLAN_INVALID_STATE'});
 await assert.rejects(f.storage.turnMove(owner,accept(p),true),{code:'MOVE_PLAN_INVALID_STATE'});
 assert.equal(f.mutations.length,2);
 assert.deepEqual(f.fs.get(root+'/'+from).bytes,source);
 assert.equal(f.fs.has(root+'/'+to),false);
});
