import test from 'node:test';
import assert from 'node:assert/strict';
import {request} from 'node:http';
import {mkdtemp,rm,readdir,readFile,writeFile,mkdir,lstat,realpath,open,link,unlink,rmdir} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {MOVE_PLAN,MOVE_APPROVAL,MOVE_CONCEPT7_SITE,executeSftpMoveCanary} from '../src/sftp-write-canary.mjs';
import {createSftpReader} from '../src/sftp-read.mjs';
import {sha} from '../src/security.mjs';
import {handler,createServer} from '../src/server.mjs';

function adapt(fn){
 return (...args)=>{const cb=args.pop();Promise.resolve().then(()=>fn(...args)).then(x=>cb(null,x),e=>cb(e.code==='ENOENT'?Object.assign(new Error('missing'),{code:2}):e));};
}
async function fixture(t,{change=false}={}){
 const root=await mkdtemp(join(tmpdir(),'hmp-move-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const seen=[];
 const sftpStat=x=>({isFile:()=>x.isFile(),isDirectory:()=>x.isDirectory(),mode:x.mode,size:x.size,mtime:Math.floor(x.mtimeMs/1000)});
 const fs={
  lstat:adapt(async p=>sftpStat(await lstat(p))),realpath:adapt(realpath),mkdir:adapt(mkdir),
  open:adapt((p,m,a)=>open(p,m,a?.mode)), close:adapt(h=>h.close()),fstat:adapt(async h=>sftpStat(await h.stat())),
  write:adapt(async(h,...args)=>(await h.write(...args)).bytesWritten),
  read:adapt(async(h,...args)=>(await h.read(...args)).bytesRead),
  unlink:adapt(async p=>{seen.push(['unlink',p]);return unlink(p);}),rmdir:adapt(rmdir),
  rename:adapt(async(from,to)=>{
   seen.push(['rename',from,to]);
   if(change)await writeFile(to,'leave this untouched',{flag:'wx',mode:0o600});
   // Model OpenSSH SFTP v3 RENAME's no-overwrite regular-file behavior.
   await link(from,to);await unlink(from);
  })
 };
 return {root,fs,seen};
}

test('rename, move, undo in reverse order and cleanup preserve the fixed fixture',async t=>{
 const {root,fs,seen}=await fixture(t);
 const receipt=await executeSftpMoveCanary(fs,root,MOVE_APPROVAL);
 const dir=join(root,MOVE_PLAN.directory);
 assert.equal(receipt.status,'SFTP_MOVE_CANARY_PASS');
 assert.equal(receipt.sha256,MOVE_PLAN.sha256);
 assert.ok(receipt.renamed_verified&&receipt.moved_verified&&receipt.rollback_verified&&receipt.cleanup_verified);
 assert.deepEqual(seen,[
  ['rename',join(dir,'probe.txt'),join(dir,'renamed.txt')],
  ['rename',join(dir,'renamed.txt'),join(dir,'folder','renamed.txt')],
  ['rename',join(dir,'folder','renamed.txt'),join(dir,'renamed.txt')],
  ['rename',join(dir,'renamed.txt'),join(dir,'probe.txt')],
  ['unlink',join(dir,'probe.txt')]
 ]);
 assert.deepEqual(await readdir(root),[]);
});

test('wrong approval or existing private directory prevents any mutation',async t=>{
 const {root,fs,seen}=await fixture(t);
 await assert.rejects(executeSftpMoveCanary(fs,root,'wrong'),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 assert.deepEqual(await readdir(root),[]);
 const dir=join(root,MOVE_PLAN.directory);await mkdir(dir);
 await writeFile(join(dir,'unrelated.txt'),'leave this untouched');
 await assert.rejects(executeSftpMoveCanary(fs,root,MOVE_APPROVAL),{code:'CANARY_FIXTURE_ALREADY_EXISTS'});
 assert.deepEqual(seen,[]);assert.equal(await readFile(join(dir,'unrelated.txt'),'utf8'),'leave this untouched');
});

test('unexpected destination at rename is not overwritten or cleaned up',async t=>{
 const {root,fs,seen}=await fixture(t,{change:true});
 await assert.rejects(executeSftpMoveCanary(fs,root,MOVE_APPROVAL),{code:'MOVE_CANARY_STOPPED_CHECK_OWN_FIXTURE'});
 const dir=join(root,MOVE_PLAN.directory);
 assert.ok((await readFile(join(dir,'probe.txt'),'utf8')).startsWith('Hosting Manager Plus'));
 assert.equal(await readFile(join(dir,'renamed.txt'),'utf8'),'leave this untouched');
 assert.equal(seen.length,1);
});

test('move canary is disabled by default and requires exact site, digest and write scope',async t=>{
 let invocations=0;
 const args={site:MOVE_PLAN.site,approval_sha256:MOVE_APPROVAL};
 const fn=handler({policies:new Map(),sftp:{runMoveCanary:async()=>{invocations++;return {ok:true};}}});
 const owner={subject:'fixture',scopes:new Set(['hosting:read','hosting:stage'])};
 await assert.rejects(fn('run_sftp_move_canary',args,{...owner,scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(fn('run_sftp_move_canary',{...args,site:'concept-webactueel-4.com'},owner),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(fn('run_sftp_move_canary',{...args,approval_sha256:'wrong'},owner),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 assert.equal(invocations,0);
 assert.equal((await fn('run_sftp_move_canary',args,owner)).ok,true);
 const reader=createSftpReader({bindings:new Map(),provider:{}});
 await assert.rejects(reader.runMoveCanary(args.site,args.approval_sha256),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 const remote=createServer({publicUrl:'http://127.0.0.1',issuer:'http://127.0.0.1',acceptedHosts:['127.0.0.1'],authenticate:async()=>owner,invoke:fn});
 await new Promise((resolve,reject)=>{remote.once('error',reject);remote.listen(0,'127.0.0.1',resolve);});
 t.after(()=>new Promise(resolve=>remote.close(resolve)));
 const r=await new Promise((resolve,reject)=>{
  const req=request({hostname:'127.0.0.1',port:remote.address().port,path:'/mcp',method:'POST',
   headers:{host:'127.0.0.1','content-type':'application/json',accept:'application/json, text/event-stream'}},res=>{
   let text='';res.on('data',x=>text+=x);res.on('end',()=>resolve({status:res.statusCode,value:JSON.parse(text)}));res.on('error',reject);
  });req.on('error',reject);req.end(JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}}));
 });
 assert.equal(r.status,200);
 assert.equal(r.value.result.tools.some(x=>x.name==='run_sftp_move_canary'),false);
});

test('move gate refuses provider identity drift before any SSH connection',async()=>{
 const site=MOVE_PLAN.site,parent='concept-webactueel-4.com',account='u123';
 const root='/home/'+account+'/domains/'+parent+'/public_html/test';
 const conf={parent,account,root,order:12};
 let dials=0;
 const make=(bound,live)=>createSftpReader({bindings:new Map([[site,bound]]),provider:{resolve:async()=>live},moveCanaryEnabled:true,clientFactory:()=>{dials++;throw Error('must not connect');}});
 await assert.rejects(make(conf,{...conf,domain:site,root:root+'2'}).runMoveCanary(site,MOVE_APPROVAL),{code:'SFTP_SCOPE_MISMATCH'});
 await assert.rejects(make({...conf,root:root+'2'},conf).runMoveCanary(site,MOVE_APPROVAL),{code:'CANARY_STAGING_ONLY'});
 assert.equal(dials,0);
});


test('Concept 7 fixed fixture requires its own site-specific approval and cleans up',async t=>{
 const {root,fs,seen}=await fixture(t);
 const site=MOVE_CONCEPT7_SITE,digest=sha(JSON.stringify({...MOVE_PLAN,site}));
 await assert.rejects(executeSftpMoveCanary(fs,root,MOVE_APPROVAL,site),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(executeSftpMoveCanary(fs,root,digest,'concept-webactueel-7.com'),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 assert.deepEqual(seen,[]);
 const r=await executeSftpMoveCanary(fs,root,digest,site);
 assert.equal(r.site,site);assert.equal(r.sha256,MOVE_PLAN.sha256);
 assert.ok(r.renamed_verified&&r.moved_verified&&r.rollback_verified&&r.cleanup_verified);
 assert.deepEqual(await readdir(root),[]);
});
test('a second-site approval cannot select a different configured site or changed root',async()=>{
 const site=MOVE_CONCEPT7_SITE,parent='concept-webactueel-7.com',account='u123';
 const root='/home/'+account+'/domains/'+parent+'/public_html/test',conf={parent,account,root,order:12};
 const hash=sha(JSON.stringify({...MOVE_PLAN,site}));
 let dials=0;
 const reader=createSftpReader({bindings:new Map([[site,conf]]),provider:{resolve:async()=>({...conf,domain:site,order:13})},moveCanaryEnabled:true,moveCanarySite:site,clientFactory:()=>{dials++;throw Error('must not connect');}});
 await assert.rejects(reader.runMoveCanary(MOVE_PLAN.site,MOVE_APPROVAL),{code:'MOVE_CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(reader.runMoveCanary(site,hash),{code:'SFTP_SCOPE_MISMATCH'});
 assert.equal(dials,0);
});
