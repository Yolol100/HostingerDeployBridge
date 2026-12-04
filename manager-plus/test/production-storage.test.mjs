import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {sha,GateError} from '../src/security.mjs';
import {ScopedStorage,stagingPolicies} from '../src/core.mjs';
import {ProductionStorage,productionPolicies} from '../src/production-storage.mjs';

const SITE='production.example.test',REL='assets/test.txt',SUB='synthetic-owner';
const bytes=Buffer.from('private fixture baseline\r\n');
async function fixture(t,{liveEnabled=true,allowDelete=true,allowCreate=true,allowMove=true,allowDirectories=true}={}){
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-production-fixture-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const root=path.join(dir,'public_html'),stateDir=path.join(dir,'private-state');
  await fs.mkdir(path.join(root,'assets'),{recursive:true,mode:0o755});await fs.mkdir(stateDir,{mode:0o700});
  const full=path.join(root,REL);await fs.writeFile(full,bytes,{mode:0o640});
  const row={site:SITE,parent:SITE,root,parentRoot:root,account:'synthetic',order:1,prefixes:['assets'],allowCreate,allowDelete,allowMove,allowDirectories,exclusiveFilesystemLease:true};
  const policies=productionPolicies([row]);
  let record={domain:SITE,parent:SITE,root,parentRoot:root,relativeRoot:'',type:'wordpress',account:'synthetic',order:1,excludedRoots:[]};
  const provider={resolve:async()=>({...record})};
  const storage=new ProductionStorage({provider,policies,stateDir,enabled:true,liveEnabled});
  const args=p=>({site:p.site,path:p.path,plan_id:p.plan_id,approval_sha256:p.approval_sha256,...(p.destination?{destination:p.destination}:{})});
  const plan=()=>storage.prepareDelete(SUB,{site:SITE,path:REL,expected_sha256:sha(bytes)});
  return {storage,root,stateDir,full,provider,row,plan,args,drift:patch=>{record={...record,...patch};}};
}
const rejects=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
test('explicit production policy is separate from staging and requires an exclusive lease',()=>{
  const root='/home/synthetic/public_html';
  const row={site:SITE,parent:SITE,root,parentRoot:root,account:'synthetic',order:1,prefixes:['assets'],allowCreate:true,allowDelete:true,exclusiveFilesystemLease:true};
  assert.equal(productionPolicies([row]).get(SITE).environment,'production');
  assert.throws(()=>productionPolicies([{...row,exclusiveFilesystemLease:false}]),GateError);
  assert.throws(()=>productionPolicies([{...row,parentRoot:'/home/other/public_html'}]),GateError);
  assert.throws(()=>productionPolicies([{...row,prefixes:['wp-config.php']}]),GateError);
  assert.throws(()=>stagingPolicies([{site:SITE,parent:SITE,root,prefixes:['assets'],allowCreate:true,allowCache:false}]),GateError);
});
test('production preflight does not mutate a file and does not claim verified write access',async t=>{
  const f=await fixture(t);
  const r=await f.storage.preflight(SITE,REL);
  assert.equal(r.local_access_checks_passed,true);assert.equal(r.write_access_verified,false);
  assert.equal(r.baseline_sha256,sha(bytes));assert.deepEqual(await fs.readFile(f.full),bytes);
});
test('production access requires explicit policy, enablement and matching account/order',async t=>{
  const f=await fixture(t,{liveEnabled:false});await rejects(f.plan(),'PRODUCTION_WRITES_NOT_ENABLED');
  const g=await fixture(t);g.drift({order:2});await rejects(g.plan(),'PRODUCTION_TARGET_MAPPING_MISMATCH');
  g.drift({order:1,account:'different'});await rejects(g.plan(),'PRODUCTION_TARGET_MAPPING_MISMATCH');
});
test('production deletion prepares exact backup, verifies absence, and restores bytes and mode',async t=>{
  const f=await fixture(t),p=await f.plan();assert.deepEqual(await fs.readFile(f.full),bytes);
  assert.equal(p.before_sha256,sha(bytes));assert.equal(p.after_sha256,null);
  assert.deepEqual(await fs.readFile(path.join(f.stateDir,p.plan_id,'old.bin')),bytes);
  const a=await f.storage.apply(SUB,f.args(p));assert.equal(a.status,'REMOVED_ABSENCE_VERIFIED');
  await assert.rejects(fs.stat(f.full),{code:'ENOENT'});
  assert.equal((await f.storage.rollback(SUB,f.args(p))).status,'ROLLED_BACK_VERIFIED');
  assert.deepEqual(await fs.readFile(f.full),bytes);assert.equal((await fs.stat(f.full)).mode&0o777,0o640);
});
test('production delete checks digest, permission and stale baseline',async t=>{
  const f=await fixture(t,{allowDelete:false});await rejects(f.plan(),'DELETE_NOT_AUTHORIZED_OR_FILE_MISSING');
  const g=await fixture(t);
  await rejects(g.storage.prepareDelete(SUB,{site:SITE,path:REL,expected_sha256:'0'.repeat(64)}),'BASELINE_DIGEST_MISMATCH');
  const p=await g.plan();await fs.writeFile(g.full,'concurrent change');
  await rejects(g.storage.apply(SUB,g.args(p)),'BASELINE_CHANGED_AFTER_PLAN');assert.equal(await fs.readFile(g.full,'utf8'),'concurrent change');
});
test('deletion rollback refuses to overwrite a replacement by another writer',async t=>{
  const f=await fixture(t),p=await f.plan();await f.storage.apply(SUB,f.args(p));
  await fs.writeFile(f.full,'new unrelated file');
  await rejects(f.storage.rollback(SUB,f.args(p)),'ROLLBACK_CONFLICT');
  assert.equal(await fs.readFile(f.full,'utf8'),'new unrelated file');
});
test('existing staging policy does not acquire delete privileges',async t=>{
  const f=await fixture(t),site='staging.example.test',root=path.join(f.root,'stage');
  await fs.mkdir(path.join(root,'assets'),{recursive:true});
  await fs.writeFile(path.join(root,REL),bytes);
  const provider={resolve:async()=>({domain:site,parent:'example.test',root,parentRoot:f.root,relativeRoot:'stage',account:'synthetic',order:1,type:'wordpress'})};
  const storage=new ScopedStorage({provider,policies:stagingPolicies([{site,parent:'example.test',root,prefixes:['assets'],allowCreate:true,allowCache:false}]),stateDir:f.stateDir,enabled:true});
  await rejects(storage.prepareDelete(SUB,{site,path:REL,expected_sha256:sha(bytes)}),'DELETE_NOT_AUTHORIZED_OR_FILE_MISSING');
});

test('rename and move use one approved two-path plan with verified backup and rollback',async t=>{
  const f=await fixture(t),destination='assets/renamed.txt',dest=path.join(f.root,destination);
  const p=await f.storage.prepareMove(SUB,{site:SITE,path:REL,destination,expected_sha256:sha(bytes)});
  assert.deepEqual(await fs.readFile(f.full),bytes);await assert.rejects(fs.stat(dest),{code:'ENOENT'});
  assert.deepEqual(await fs.readFile(path.join(f.stateDir,p.plan_id,'old.bin')),bytes);
  await rejects(f.storage.apply(SUB,{...f.args(p),destination:'assets/different.txt'}),'MOVE_PLAN_TARGET_MISMATCH');
  assert.equal((await f.storage.apply(SUB,f.args(p))).status,'MOVED_BYTES_AND_MODE_VERIFIED');
  await assert.rejects(fs.stat(f.full),{code:'ENOENT'});assert.deepEqual(await fs.readFile(dest),bytes);assert.equal((await fs.stat(dest)).mode&0o777,0o640);
  assert.equal((await f.storage.rollback(SUB,f.args(p))).status,'ROLLED_BACK_VERIFIED');
  assert.deepEqual(await fs.readFile(f.full),bytes);await assert.rejects(fs.stat(dest),{code:'ENOENT'});
});
test('move never overwrites an existing destination and refuses stale targets',async t=>{
  const f=await fixture(t),destination='assets/renamed.txt',dest=path.join(f.root,destination),args={site:SITE,path:REL,destination,expected_sha256:sha(bytes)};
  await fs.writeFile(dest,'existing');
  await rejects(f.storage.prepareMove(SUB,args),'MOVE_DESTINATION_EXISTS');
  await fs.unlink(dest);const p=await f.storage.prepareMove(SUB,args);await fs.writeFile(dest,'third-party');
  await rejects(f.storage.apply(SUB,f.args(p)),'MOVE_DESTINATION_EXISTS');
  assert.deepEqual(await fs.readFile(f.full),bytes);assert.equal(await fs.readFile(dest,'utf8'),'third-party');
});
test('move policy, protected paths and rollback conflicts fail closed',async t=>{
  const f=await fixture(t,{allowMove:false});
  await rejects(f.storage.prepareMove(SUB,{site:SITE,path:REL,destination:'assets/renamed.txt',expected_sha256:sha(bytes)}),'MOVE_NOT_AUTHORIZED');
  const g=await fixture(t);
  await assert.rejects(g.storage.prepareMove(SUB,{site:SITE,path:REL,destination:'assets/wp-config.php',expected_sha256:sha(bytes)}),GateError);
  const destination='assets/renamed.txt',p=await g.storage.prepareMove(SUB,{site:SITE,path:REL,destination,expected_sha256:sha(bytes)});
  await g.storage.apply(SUB,g.args(p));await fs.writeFile(g.full,'unrelated');
  await rejects(g.storage.rollback(SUB,g.args(p)),'ROLLBACK_CONFLICT');
  assert.equal(await fs.readFile(g.full,'utf8'),'unrelated');
});
test('interrupted two-path operation retains the journal and release lock',async t=>{
  const f=await fixture(t),destination='assets/renamed.txt';
  const p=await f.storage.prepareMove(SUB,{site:SITE,path:REL,destination,expected_sha256:sha(bytes)});
  f.storage.remove=async()=>{throw Error('simulated interruption')};
  await rejects(f.storage.apply(SUB,f.args(p)),'RECOVERY_REQUIRED_DO_NOT_RETRY');
  assert.equal((await f.storage.status(SUB,f.args(p))).status,'recovery_required');
  await rejects(f.storage.apply(SUB,f.args(p)),'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR');
});

test('create a directory and rollback only the exact newly created empty directory',async t=>{
  const f=await fixture(t),rel='assets/new-folder',full=path.join(f.root,rel);
  const p=await f.storage.prepareDirectory(SUB,{site:SITE,path:rel,operation:'mkdir',expected_sha256:null});
  await assert.rejects(fs.stat(full),{code:'ENOENT'});
  assert.equal((await f.storage.applyDirectory(SUB,f.args(p))).status,'DIRECTORY_CREATED_VERIFIED');
  assert.equal((await f.storage.inspectDirectory(SITE,rel)).empty,true);
  assert.equal((await f.storage.rollbackDirectory(SUB,f.args(p))).status,'ROLLED_BACK_VERIFIED');
  await assert.rejects(fs.stat(full),{code:'ENOENT'});
});
test('remove and restore only an explicitly approved empty directory with its original mode',async t=>{
  const f=await fixture(t),rel='assets/empty-folder',full=path.join(f.root,rel);
  await fs.mkdir(full,{mode:0o750});const b=await f.storage.inspectDirectory(SITE,rel);
  const p=await f.storage.prepareDirectory(SUB,{site:SITE,path:rel,operation:'rmdir',expected_sha256:b.baseline_sha256});
  assert.equal((await f.storage.applyDirectory(SUB,f.args(p))).status,'EMPTY_DIRECTORY_REMOVED_VERIFIED');
  await assert.rejects(fs.stat(full),{code:'ENOENT'});
  assert.equal((await f.storage.rollbackDirectory(SUB,f.args(p))).status,'ROLLED_BACK_VERIFIED');
  assert.equal((await fs.stat(full)).mode&0o777,0o750);
});
test('directory removal refuses nonempty directories, scope roots, and changes after preparation',async t=>{
  const f=await fixture(t),rel='assets/folder',full=path.join(f.root,rel);await fs.mkdir(full);
  const b=await f.storage.inspectDirectory(SITE,rel);
  const p=await f.storage.prepareDirectory(SUB,{site:SITE,path:rel,operation:'rmdir',expected_sha256:b.baseline_sha256});
  await fs.writeFile(path.join(full,'new.txt'),'concurrent content');
  await rejects(f.storage.applyDirectory(SUB,f.args(p)),'DIRECTORY_BASELINE_CHANGED');
  const c=await f.storage.inspectDirectory(SITE,rel);
  await rejects(f.storage.prepareDirectory(SUB,{site:SITE,path:rel,operation:'rmdir',expected_sha256:c.baseline_sha256}),'DIRECTORY_NONEMPTY_OR_BASELINE_CHANGED');
  await rejects(f.storage.inspectDirectory(SITE,'assets'),'DIRECTORY_NOT_AUTHORIZED');
  assert.equal(await fs.readFile(path.join(full,'new.txt'),'utf8'),'concurrent content');
});
test('directory rollback never removes subsequently added files and policy remains explicit',async t=>{
  const f=await fixture(t),rel='assets/folder',full=path.join(f.root,rel);
  const p=await f.storage.prepareDirectory(SUB,{site:SITE,path:rel,operation:'mkdir',expected_sha256:null});
  await f.storage.applyDirectory(SUB,f.args(p));await fs.writeFile(path.join(full,'later.txt'),'keep');
  await rejects(f.storage.rollbackDirectory(SUB,f.args(p)),'ROLLBACK_CONFLICT');
  assert.equal(await fs.readFile(path.join(full,'later.txt'),'utf8'),'keep');
  const g=await fixture(t,{allowDirectories:false});
  await rejects(g.storage.inspectDirectory(SITE,rel),'DIRECTORY_NOT_AUTHORIZED');
});

test('production storage refuses unknown isolation and any approved prefix overlapping another site',async t=>{
 const f=await fixture(t);
 f.drift({excludedRoots:undefined});await rejects(f.plan(),'PRODUCTION_ROOT_ISOLATION_UNVERIFIED');
 f.drift({excludedRoots:['assets/child']});await rejects(f.plan(),'PRODUCTION_PREFIX_OVERLAPS_OTHER_SITE');
 f.drift({excludedRoots:['other-site']});assert.ok(await f.plan());
});
