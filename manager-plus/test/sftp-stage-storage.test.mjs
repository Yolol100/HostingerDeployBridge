import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {BINARY_QA_FIXTURE,BINARY_QA_SHA256,SftpStageStorage,VROOM_COPY_PATH,VROOM_COPY_SITE,CONFIGURED_THEME_COPY_PATH} from '../src/sftp-stage-storage.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {sha} from '../src/security.mjs';

const site='test.example.com',parent='example.com',parentRoot='/home/u123/domains/example.com/public_html';
const root=parentRoot+'/test',dir=root+'/hmp-file-lifecycle',rel='hmp-file-lifecycle/probe.css',full=root+'/'+rel;
const first=Buffer.from('.tps {color: green}\r\n'),second=Buffer.from('.tps {color: yellow}\n');
const who='qa-owner-remote';
const binary=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGNgsKm48+EXAAiBA3tZR6ijAAAAAElFTkSuQmCC','base64');
async function fixture(t,{missingExtension=false,mode=0o700,initialDirectory=true,fixtureOnly=false,binaryFixture=false,vroomCopyEnabled=false,configuredThemeCopy=false,domain=site,main=parent}={}){
 const stateDir=await fs.mkdtemp(path.join(os.tmpdir(),'sftp-stage-state-'));
 t.after(()=>fs.rm(stateDir,{recursive:true,force:true}));
 const files=new Map(),trace=[];
 const gone=()=>Object.assign(new Error('absent'),{code:2});
 let clock=42,hasDirectory=initialDirectory;
 const attrs=(d,m)=>({mode:m,uid:12345,gid:12345,isDirectory:()=>d,isFile:()=>!d});
 const last=p=>files.has(p)?{...attrs(false,0o600),size:files.get(p).b.length,mtime:files.get(p).time}:null;
 const ss={
  realpath:(p,cb)=>cb(null,p),
  lstat:(p,cb)=>p===root?cb(null,attrs(true,0o755)):p===dir?(hasDirectory?cb(null,attrs(true,mode)):cb(gone())):files.has(p)?cb(null,last(p)):cb(gone()),
  mkdir:(p,o,cb)=>{assert.equal(p,dir);assert.equal(o.mode,0o700);assert.equal(hasDirectory,false);hasDirectory=true;trace.push('mkdir');cb();},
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
 const provider={resolve:async name=>({domain:name,parent:main,order:44,account:'u123',root,parentRoot,relativeRoot:'test'})};
 const policies=stagingPolicies([{site:domain,parent:main,root,prefixes:['hmp-file-lifecycle'],allowCreate:true,allowCache:false}]);
 const storage=new SftpStageStorage({provider,policies,stateDir,enabled:true,vroomCopyEnabled,configuredThemeCopySites:new Set(configuredThemeCopy?[domain]:[]),fixtureOnlySites:new Set(fixtureOnly?[domain]:[]),binaryFixtureSites:new Set(binaryFixture?[domain]:[]),transport:{withStagingSession:async(name,fn)=>{assert.equal(name,domain);return fn(ss,root);}},downloadHosts:['mock.example.test'],download:async()=>first});
 const args=plan=>({plan_id:plan.plan_id,approval_sha256:plan.approval_sha256,site:domain,path:rel});
 return {files,trace,storage,args,stateDir,setDirectory:value=>{hasDirectory=value;}};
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
test('full plan storage archives only verified rolled-back plans without losing receipts',async t=>{
 const f=await fixture(t,{fixtureOnly:true}),u=f.storage;
 const original=await u.prepare(who,site,rel,'create',first);
 await u.apply(who,f.args(original)); await u.rollback(who,f.args(original));
 const applied=await u.prepare(who,site,rel,'create',first);
 await u.apply(who,f.args(applied));
 for(let i=0;i<30;i++){
  const d=path.join(f.stateDir,'cafed00d-0000-0000-0000-'+String(i).padStart(12,'0'));
  await fs.mkdir(d,{mode:0o700});await fs.writeFile(path.join(d,'preserve'),first,{mode:0o600});
 }
 const revised=await u.prepareAttachment(who,{site,path:rel,operation:'replace',file:{file_id:'fixture',download_url:'https://mock.example.test/demo'}}).catch(e=>e);
 assert.equal(revised.code,'NO_CHANGE');
 const next=await u.prepareText(who,{site,path:rel,expected_sha256:sha(first),text:second.toString()});
 assert.equal((await u.status(who,f.args(original))).status,'rolled_back');
 assert.deepEqual(await fs.readdir(path.join(f.stateDir,'archive-rolled-back')),[original.plan_id]);
 assert.equal((await u.status(who,f.args(applied))).status,'applied');
 assert.equal((await u.readText(site,rel)).sha256,sha(first));
 await u.apply(who,f.args(next));
 assert.equal((await u.readText(site,rel)).sha256,sha(second));
 await u.rollback(who,f.args(next));
 assert.equal((await u.readText(site,rel)).sha256,sha(first));
 await assert.rejects(u.apply(who,f.args(original)),{code:'PLAN_NOT_PREPARED_OR_EXPIRED'});
 await assert.rejects(u.rollback(who,f.args(applied)),{code:'ROLLBACK_CONFLICT'});
 const leaf=await u.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
 await u.apply(who,f.args(leaf));
 assert.equal(f.files.size,0);
});
test('normal writes still refuse quota overflow and preserve every active journal',async t=>{
 const f=await fixture(t);
 for(let i=0;i<32;i++)await fs.mkdir(path.join(f.stateDir,'deadbeef-0000-0000-0000-'+String(i).padStart(12,'0')),{mode:0o700});
 await assert.rejects(f.storage.prepare(who,site,rel,'create',first),{code:'PRIVATE_PLAN_STORAGE_LIMIT'});
 const dirs=await fs.readdir(f.stateDir);
 assert.equal(dirs.filter(n=>n.startsWith('deadbeef')).length,32);
 assert.deepEqual(await fs.readdir(path.join(f.stateDir,'archive-rolled-back')),[]);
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

test('one pinned synthetic binary fixture is binary-exact and cannot broaden read or write paths',async t=>{
 const f=await fixture(t,{fixtureOnly:true,binaryFixture:true});
 const file=root+'/'+BINARY_QA_FIXTURE;
 await assert.rejects(f.storage.readBinaryFixture(site,BINARY_QA_FIXTURE),{code:'SFTP_BINARY_FIXTURE_MISSING'});
 f.files.set(file,{b:binary,time:1});
 const result=await f.storage.readBinaryFixture(site,BINARY_QA_FIXTURE);
 assert.deepEqual(result.data,binary);
 assert.equal(result.receipt.sha256,sha(binary));
 assert.equal(result.receipt.website_changed,false);
 const {TOOLS}=await import('../src/server.mjs');
 assert.equal(TOOLS.some(tool=>tool.name==='readBinaryFixture'),false);
 await assert.rejects(f.storage.readBinaryFixture(parent,BINARY_QA_FIXTURE),{code:'SFTP_BINARY_FIXTURE_NOT_ALLOWED'});
 await assert.rejects(f.storage.readBinaryFixture(site,'hmp-file-lifecycle/other.png'),{code:'SFTP_BINARY_FIXTURE_NOT_ALLOWED'});
 await assert.rejects(f.storage.prepare(who,site,BINARY_QA_FIXTURE,'replace',binary),{code:'SFTP_LIFECYCLE_PATH_OR_SIZE'});
 await assert.rejects(f.storage.readText(site,BINARY_QA_FIXTURE),{code:'SFTP_LIFECYCLE_PATH_NOT_ALLOWED'});
 const disabled=await fixture(t,{fixtureOnly:true});
 await assert.rejects(disabled.storage.readBinaryFixture(site,BINARY_QA_FIXTURE),{code:'SFTP_BINARY_FIXTURE_NOT_ALLOWED'});
 const changed=Buffer.from(binary);changed[25]^=1;
 f.files.set(file,{b:changed,time:2});
 await assert.rejects(f.storage.readBinaryFixture(site,BINARY_QA_FIXTURE),{code:'SFTP_BINARY_FIXTURE_BYTES_CHANGED'});
 f.files.set(file,{b:Buffer.concat([binary,Buffer.of(0)]),time:3});
 await assert.rejects(f.storage.readBinaryFixture(site,BINARY_QA_FIXTURE),{code:'SFTP_BINARY_FIXTURE_BYTES_CHANGED'});
 assert.deepEqual(f.trace,[]);
});

test('durable lifecycle over real SSH and the OpenSSH SFTP subsystem',async t=>{
 const {constants}=await import('node:fs');
 const {spawn}=await import('node:child_process');
 const {default:ssh2}=await import('ssh2');
 const {createHash}=await import('node:crypto');
 const {createSftpReader}=await import('../src/sftp-read.mjs');
 const subsystem='/usr/lib/openssh/sftp-server';
 try{await fs.access(subsystem,constants.X_OK);}catch{t.skip('OpenSSH SFTP subsystem not installed in test environment');return;}
 const sandbox=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-real-remote-'));
 t.after(()=>fs.rm(sandbox,{recursive:true,force:true}));
 const pRoot=path.join(sandbox,'public_html'),stage=path.join(pRoot,'test'),work=path.join(stage,'hmp-file-lifecycle');
 const journal=path.join(sandbox,'journal');
 await fs.mkdir(work,{recursive:true,mode:0o700});await fs.mkdir(journal,{mode:0o700});
 const identity={domain:site,parent,order:44,account:'u123',root:stage,parentRoot:pRoot,relativeRoot:'test'};
 const policies=stagingPolicies([{site,parent,root:stage,prefixes:['hmp-file-lifecycle'],allowCreate:true,allowCache:false}]);
 const {private:hostPrivate,public:hostPublic}=ssh2.utils.generateKeyPairSync('ed25519');
 const {private:userPrivate,public:userPublic}=ssh2.utils.generateKeyPairSync('ed25519');
 const expected=ssh2.utils.parseKey(userPublic), host=ssh2.utils.parseKey(hostPublic);
 const conns=new Set(),children=new Set();
 const server=new ssh2.Server({hostKeys:[hostPrivate]},c=>{
  conns.add(c);c.on('error',()=>{});c.once('close',()=>conns.delete(c));
  c.on('authentication',ctx=>{
   if(ctx.method!=='publickey'||ctx.username!==identity.account||!ctx.key.data.equals(expected.getPublicSSH()))return ctx.reject(['publickey']);
   if(ctx.signature&&!expected.verify(ctx.blob,ctx.signature,ctx.hashAlgo))return ctx.reject(['publickey']);
   ctx.accept();
  });
  c.on('ready',()=>c.on('session',accept=>accept().on('subsystem',(accept,reject,q)=>{
   if(q.name!=='sftp')return reject();
   const channel=accept(), child=spawn(subsystem,['-d',stage]);
   children.add(child);child.on('error',()=>channel.destroy());child.once('close',()=>children.delete(child));
   child.stdin.on('error',()=>channel.destroy());child.stderr.resume();channel.on('error',()=>child.kill());
   channel.once('close',()=>child.kill());channel.pipe(child.stdin);child.stdout.pipe(channel);
  })));
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 try{
  const provider={resolve:async()=>identity};
  const clientFactory=()=>{const c=new ssh2.Client(),start=c.connect.bind(c);c.connect=o=>start({...o,host:'127.0.0.1',port:server.address().port});return c;};
  const binding={...identity,pin:createHash('sha256').update(host.getPublicSSH()).digest(),ip:'1.1.1.1',privateKey:Buffer.from(userPrivate),files:new Set()};
  const transport=createSftpReader({bindings:new Map([[site,binding]]),provider,clientFactory});
  const opts={provider,transport,policies,stateDir:journal,enabled:true};
  const u=new SftpStageStorage(opts);
  const args=p=>({plan_id:p.plan_id,approval_sha256:p.approval_sha256,site,path:rel});
  const c=await u.prepare(who,site,rel,'create',first);
  await u.apply(who,args(c));
  assert.deepEqual(await fs.readFile(path.join(stage,rel)),first);
  const a=await u.prepareText(who,{site,path:rel,expected_sha256:sha(first),text:second.toString()});
  await u.apply(who,args(a));
  assert.deepEqual(await fs.readFile(path.join(stage,rel)),second);
  const restarted=new SftpStageStorage(opts);
  await restarted.rollback(who,args(a));
  assert.equal((await restarted.readText(site,rel)).sha256,sha(first));
  const d=await restarted.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
  await restarted.apply(who,args(d));
  await assert.rejects(fs.stat(path.join(stage,rel)),{code:'ENOENT'});
  await restarted.rollback(who,args(d));
  assert.deepEqual(await fs.readFile(path.join(stage,rel)),first);
  assert.deepEqual(await fs.readdir(work),['probe.css']);
  // The synthetic binary target is provisioned in the local test sandbox only.
  const binaryPath=path.join(stage,BINARY_QA_FIXTURE);
  await fs.writeFile(binaryPath,binary,{flag:'wx',mode:0o600});
  const canary=new SftpStageStorage({...opts,fixtureOnlySites:new Set([site]),binaryFixtureSites:new Set([site])});
  const read=await canary.readBinaryFixture(site,BINARY_QA_FIXTURE);
  assert.deepEqual(read.data,binary);
  assert.equal(read.receipt.sha256,BINARY_QA_SHA256);
  assert.deepEqual(await fs.readFile(binaryPath),binary);

 }finally{
  for(const c of conns)c.end();
  for(const child of children)child.kill();
  await new Promise(resolve=>server.close(resolve));
 }
});

test('cached installed-app test preparation is confined to one exact staging fixture',async()=>{
 const {handler}=await import('../src/server.mjs');
 const exact='test.concept-webactueel-4.com',path='hmp-file-lifecycle/probe.css',called=[];
 const stage={target:(s,p)=>s===exact&&p.startsWith('hmp-file-lifecycle/'),
  prepare:async(...p)=>{called.push(['create',p[3]]);return 'create';},
  prepareDelete:async()=>{called.push(['delete']);return 'delete';},
  prepareText:async()=>{called.push(['edit']);return 'edit';}};
 const run=handler({provider:{},storage:{prepareText:async()=>{called.push(['ordinary']);return 'ordinary';}},policies:new Map(),sftpStage:stage});
 const actor={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 const input={site:exact,path,expected_sha256:sha(Buffer.from('HMP_QA_MISSING_BASELINE_V1')),text:'.x{color:green}'};
 assert.equal(await run('prepare_text_change',input,actor),'create');
 assert.equal(await run('prepare_text_change',{...input,expected_sha256:sha(Buffer.from('old')),text:'[[HMP QA DELETE V1]]'},actor),'delete');
 assert.equal(await run('prepare_text_change',{...input,path:'hmp-file-lifecycle/other.css'},actor),'edit');
 assert.equal(await run('prepare_text_change',{...input,site:'example.com'},actor),'ordinary');
 assert.deepEqual(called,[['create','create'],['delete'],['edit'],['ordinary']]);
 await assert.rejects(run('prepare_text_change',{...input,text:'[[HMP QA DELETE V1]]'},actor),{code:'INVALID_TEXT_CHANGE'});
});

test('five exact fixture identities use the existing native tool without accepting sibling files',async()=>{
 const {handler}=await import('../src/server.mjs');
 const {NATIVE_QA_FIXTURE}=await import('../src/sftp-stage-storage.mjs');
 const sites=new Set(Array.from({length:5},(_,i)=>'test'+i+'.example.test'));
 const policies=new Map([...sites].map(site=>[site,{}]));
 const calls=[];
 const scope=new SftpStageStorage({enabled:true,policies,fixtureOnlySites:sites});
 scope.prepare=async(subject,site,path,action)=>{calls.push({site,path,action});return action;};
 scope.prepareDelete=async(subject,args)=>scope.prepare(subject,args.site,args.path,'delete');
 scope.prepareText=async(subject,args)=>scope.prepare(subject,args.site,args.path,'replace');
 const storage={prepareText:async()=>{throw new Error('ordinary write not enabled');}};
 const invoke=handler({provider:{},policies:new Map(),storage,sftpStage:scope});
 const actor={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 for(const site of sites){
  const input={site,path:NATIVE_QA_FIXTURE,expected_sha256:sha(Buffer.from('HMP_QA_MISSING_BASELINE_V1')),text:'.qa{color:green}'};
  assert.equal(await invoke('prepare_text_change',input,actor),'create');
  assert.equal(await invoke('prepare_text_change',{...input,expected_sha256:sha(Buffer.from(input.text)),text:'.qa{color:blue}'},actor),'replace');
  assert.equal(await invoke('prepare_text_change',{...input,expected_sha256:sha(Buffer.from('original')),text:'[[HMP QA DELETE V1]]'},actor),'delete');
  await assert.rejects(invoke('prepare_text_change',{...input,path:'hmp-file-lifecycle/other.css'},actor),/ordinary write not enabled/);
 }
 assert.equal(calls.length,15);
 assert.ok(calls.every(x=>x.path===NATIVE_QA_FIXTURE));
});

test('only approved apply initializes a missing private folder for an exact staging fixture',async t=>{
 const f=await fixture(t,{initialDirectory:false,fixtureOnly:true});
 const p=await f.storage.prepare(who,site,rel,'create',first);
 assert.equal(p.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.deepEqual(f.trace,[]);
 await assert.rejects(f.storage.apply('other-owner',f.args(p)),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
 assert.deepEqual(f.trace,[]);
 await f.storage.apply(who,f.args(p));
 assert.equal(f.trace.filter(x=>x==='mkdir').length,1);
 assert.equal((await f.storage.readText(site,rel)).sha256,sha(first));
 await f.storage.rollback(who,f.args(p));
 assert.equal(f.files.size,0);
 const old=await fixture(t,{initialDirectory:false});
 await assert.rejects(old.storage.prepare(who,site,rel,'create',first),{code:'SFTP_STAGE_DIRECTORY_UNVERIFIED'});
 assert.deepEqual(old.trace,[]);
});

test('strict create plans cannot initialize a missing private directory, including when it vanishes after preparation',async t=>{
 const f=await fixture(t,{initialDirectory:false,fixtureOnly:true}),u=f.storage;
 const prepare=()=>u.prepare(who,site,rel,'create',first,null,{requireExistingDirectory:true});
 await assert.rejects(prepare(),{code:'STAGING_DIRECTORY_MUST_EXIST'});
 assert.deepEqual(await fs.readdir(f.stateDir),[]);
 f.setDirectory(true);
 const p=await prepare();
 const raw=JSON.parse(await fs.readFile(path.join(f.stateDir,p.plan_id,'plan.json')));
 assert.equal(raw.require_existing_directory,true);
 f.setDirectory(false);
 await assert.rejects(u.apply(who,f.args(p)),{code:'STAGING_DIRECTORY_MUST_EXIST'});
 assert.equal((await u.status(who,f.args(p))).status,'prepared');
 assert.equal(f.files.size,0);
 assert.ok(!f.trace.includes('mkdir'));
 f.setDirectory(true);
 assert.equal((await u.apply(who,f.args(p))).sha256,sha(first));
 assert.equal((await u.rollback(who,f.args(p))).status,'ROLLED_BACK_VERIFIED');
 assert.equal(f.files.size,0);
 assert.ok(!f.trace.includes('mkdir'));
});

test('reserve applies only to the tiny fixed fixture and keeps room for cleanup while preserving plans',async t=>{
 const f=await fixture(t,{fixtureOnly:true}),u=f.storage;
 const fill=async(a,b)=>{for(let i=a;i<b;i++)await fs.mkdir(path.join(f.stateDir,'deadbeef-0000-0000-0000-'+String(i).padStart(12,'0')),{mode:0o700});};
 await fill(0,32);
 await assert.rejects(u.prepare(who,site,rel,'create',Buffer.alloc(1025)),{code:'PRIVATE_PLAN_STORAGE_LIMIT'});
 await assert.rejects(u.prepare(who,site,'hmp-file-lifecycle/other.css','create',first),{code:'SFTP_LIFECYCLE_PATH_OR_SIZE'});
 const p=await u.prepare(who,site,rel,'create',first);
 await u.apply(who,f.args(p));
 await fill(32,63);
 await assert.rejects(u.prepare(who,site,rel,'replace',second,sha(first)),{code:'PRIVATE_PLAN_STORAGE_LIMIT'});
 const cleanup=await u.prepareDelete(who,{site,path:rel,expected_sha256:sha(first)});
 assert.equal((await u.apply(who,f.args(cleanup))).status,'DELETED_BACKUP_RETAINED_VERIFIED');
 assert.equal(f.files.size,0);
 assert.equal((await u.status(who,f.args(p))).status,'applied');
 assert.equal((await fs.readdir(f.stateDir)).filter(n=>n.startsWith('deadbeef')).length,63);
 await fill(63,70);
 await assert.rejects(u.prepare(who,site,rel,'create',first),{code:'PRIVATE_PLAN_STORAGE_LIMIT'});
});


test('Vroom large copy is isolated, opt-in, bounded and exactly reversible',async t=>{
 const opts={fixtureOnly:true,domain:VROOM_COPY_SITE,main:'vroomrijscholen.nl'};
 const {storage:off}=await fixture(t,opts);
 const f=await fixture(t,{...opts,vroomCopyEnabled:true});
 const u=f.storage,p=VROOM_COPY_PATH,large=Buffer.alloc(89434,32),changed=Buffer.concat([large,Buffer.from('/* proof */')]);
 const args=q=>({site:VROOM_COPY_SITE,path:p,plan_id:q.plan_id,approval_sha256:q.approval_sha256});
 assert.equal(off.target(VROOM_COPY_SITE,p),false);
 assert.equal(u.target('vroomrijscholen.nl',p),false);
 assert.equal(u.target(VROOM_COPY_SITE,'wp-content/themes/vroom-wordpress-theme/style.css'),false);
 assert.equal(u.byteLimit(VROOM_COPY_SITE,rel),64*1024);
 await assert.rejects(u.prepare(who,VROOM_COPY_SITE,p,'create',Buffer.alloc(98305)),{code:'SFTP_LIFECYCLE_PATH_OR_SIZE'});
 const a=await u.prepare(who,VROOM_COPY_SITE,p,'create',large,null,{requireExistingDirectory:true});
 assert.equal(f.files.size,0);
 await u.apply(who,args(a));
 assert.equal((await u.readText(VROOM_COPY_SITE,p)).sha256,sha(large));
 const b=await u.prepare(who,VROOM_COPY_SITE,p,'replace',changed,sha(large));
 await u.apply(who,args(b));
 assert.equal((await u.readText(VROOM_COPY_SITE,p)).sha256,sha(changed));
 await u.rollback(who,args(b));
 assert.equal((await u.readText(VROOM_COPY_SITE,p)).sha256,sha(large));
 const c=await u.prepareDelete(who,{site:VROOM_COPY_SITE,path:p,expected_sha256:sha(large)});
 await u.apply(who,args(c));
 assert.equal(f.files.size,0);
 assert.deepEqual(f.trace.filter(x=>x==='mkdir'),[]);
});

test('Vroom uses only its bounded private reserve when the shared journal is full',async t=>{
 const f=await fixture(t,{fixtureOnly:true,domain:VROOM_COPY_SITE,main:'vroomrijscholen.nl',vroomCopyEnabled:true}),u=f.storage;
 const p=VROOM_COPY_PATH,large=Buffer.alloc(89434,32),changed=Buffer.concat([large,Buffer.from('/* proof */')]);
 const args=q=>({site:VROOM_COPY_SITE,path:p,plan_id:q.plan_id,approval_sha256:q.approval_sha256});
 const pool=path.join(f.stateDir,'vroom-staging-copy-plans');
 const full=Array.from({length:72},(_,i)=>'cafed00d-0000-0000-0000-'+String(i).padStart(12,'0'));
 for(const id of full){
  const d=path.join(f.stateDir,id);await fs.mkdir(d,{mode:0o700});await fs.writeFile(path.join(d,'preserve'),id,{mode:0o600});
 }
 await assert.rejects(u.prepare(who,VROOM_COPY_SITE,rel,'create',first),{code:'PRIVATE_PLAN_STORAGE_LIMIT'});
 const a=await u.prepare(who,VROOM_COPY_SITE,p,'create',large,null,{requireExistingDirectory:true});
 assert.equal((await fs.stat(pool)).mode&0o777,0o700);
 assert.deepEqual(await fs.readdir(pool),[a.plan_id]);
 assert.equal(f.files.size,0);
 await u.apply(who,args(a));
 const b=await u.prepare(who,VROOM_COPY_SITE,p,'replace',changed,sha(large));
 await u.apply(who,args(b));
 assert.equal((await u.readText(VROOM_COPY_SITE,p)).sha256,sha(changed));
 await u.rollback(who,args(b));
 const restored=await u.readText(VROOM_COPY_SITE,p);
 assert.equal(restored.sha256,sha(large));
 assert.equal(restored.size_bytes,89434);
 for(let i=0;i<2;i++)await fs.mkdir(path.join(pool,full[i]),{mode:0o700});
 await assert.rejects(u.prepare(who,VROOM_COPY_SITE,p,'replace',changed,sha(large)),{code:'STAGING_COPY_PLAN_STORAGE_LIMIT'});
 const c=await u.prepareDelete(who,{site:VROOM_COPY_SITE,path:p,expected_sha256:sha(large)});
 await u.apply(who,args(c));
 assert.equal(f.files.size,0);
 assert.equal((await u.status(who,args(a))).status,'applied');
 assert.equal((await u.status(who,args(b))).status,'rolled_back');
 for(const id of full)assert.equal(await fs.readFile(path.join(f.stateDir,id,'preserve'),'utf8'),id);
});

test('Vroom rejects a plan pool that is a symlink or not private',async t=>{
 const f=await fixture(t,{fixtureOnly:true,domain:VROOM_COPY_SITE,main:'vroomrijscholen.nl',vroomCopyEnabled:true}),u=f.storage;
 const pool=path.join(f.stateDir,'vroom-staging-copy-plans'),other=path.join(f.stateDir,'not-the-vroom-journal');
 await fs.mkdir(other,{mode:0o700});
 await fs.symlink(other,pool,'dir');
 const plan=()=>u.prepare(who,VROOM_COPY_SITE,VROOM_COPY_PATH,'create',Buffer.alloc(89434,32),null,{requireExistingDirectory:true});
 await assert.rejects(plan(),{code:'UNSAFE_DIRECTORY'});
 assert.deepEqual(await fs.readdir(other),[]);
 await fs.unlink(pool);
 await fs.mkdir(pool,{mode:0o755});
 await assert.rejects(plan(),{code:'UNSAFE_PRIVATE_PLAN_PARTITION'});
 assert.equal(f.files.size,0);
});

test('configured copy recipe completes the same exact lifecycle on seven staging fixtures',async t=>{
 const large=Buffer.alloc(89434,32),edited=Buffer.concat([large,Buffer.from('\n/* HMP isolated staging copy proof */\n')]);
 const path=CONFIGURED_THEME_COPY_PATH,shared=(await fixture(t)).stateDir;
 let firstReceipt;const expectedPools=[];
 for(let i=1;i<=7;i++){
  const main='package-'+i+'.example.com',domain='staging.'+main;
  const f=await fixture(t,{fixtureOnly:true,configuredThemeCopy:true,domain,main}),u=f.storage;
  u.stateDir=shared;
  const args=q=>({site:domain,path,plan_id:q.plan_id,approval_sha256:q.approval_sha256});
  assert.equal(u.target(main,path),false);
  assert.equal(u.target('sibling.'+main,path),false);
  assert.equal(u.target(domain,'wp-content/themes/theme/style.css'),false);
  if(firstReceipt)await assert.rejects(u.apply(who,args(firstReceipt)),{code:'ENOENT'});
  const create=await u.prepare(who,domain,path,'create',large,null,{requireExistingDirectory:true});
  firstReceipt??=create;
  await u.apply(who,args(create));
  assert.equal((await u.readText(domain,path)).sha256,sha(large));
  const change=await u.prepare(who,domain,path,'replace',edited,sha(large));
  await assert.rejects(u.apply('other owner',args(change)),{code:'PLAN_OWNER_OR_TARGET_MISMATCH'});
  await u.apply(who,args(change));
  assert.equal((await u.readText(domain,path)).sha256,sha(edited));
  await u.rollback(who,args(change));
  assert.equal((await u.readText(domain,path)).sha256,sha(large));
  const cleanup=await u.prepareDelete(who,{site:domain,path,expected_sha256:sha(large)});
  await u.apply(who,args(cleanup));
  assert.equal(f.files.size,0);
  expectedPools.push('theme-copy-'+sha(Buffer.from(domain)).slice(0,32));
 }
 const allocations=(await fs.readdir(shared)).filter(x=>x.startsWith('theme-copy-'));
 assert.deepEqual(allocations.sort(),expectedPools.sort());
 const off=await fixture(t);
 assert.equal(off.storage.target(site,path),false);
});
