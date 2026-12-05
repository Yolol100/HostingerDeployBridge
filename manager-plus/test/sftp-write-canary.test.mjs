import test from 'node:test';
import assert from 'node:assert/strict';
import {CANARY_PLAN,CANARY_APPROVAL,executeSftpCanary} from '../src/sftp-write-canary.mjs';

const root='/test-root',dir=root+'/'+CANARY_PLAN.directory,file=dir+'/'+CANARY_PLAN.file;
function fake({fixtureExists=false,injectChange=false}={}){
 const dirs=new Set([root]),files=new Map(),seen=[];
 if(fixtureExists){dirs.add(dir);files.set(file,Buffer.from('untouched'));}
 const stat=(p)=>dirs.has(p)?{mode:0o40700,isDirectory:()=>true,isFile:()=>false}:files.has(p)?{mode:0o100600,isFile:()=>true,isDirectory:()=>false,size:files.get(p).length,mtime:1}:null;
 const missing=()=>Object.assign(Error('no file'),{code:2});
 const s={
  lstat:(p,cb)=>stat(p)?cb(null,stat(p)):cb(missing()),
  realpath:(p,cb)=>cb(null,p),
  mkdir:(p,a,cb)=>{assert.equal(p,dir);assert.equal(a.mode,0o700);assert.ok(!dirs.has(p));dirs.add(p);seen.push('mkdir');cb();},
  open:(p,m,...a)=>{assert.equal(p,file);const cb=a.pop();if(m==='wx'){assert.equal(a[0].mode,0o600);assert.ok(!files.has(p));files.set(p,Buffer.alloc(0));}else assert.ok(files.has(p));seen.push(m);cb(null,p);},
  write:(p,b,off,n,pos,cb)=>{assert.equal(p,file);assert.equal(pos,0);files.set(p,Buffer.from(b.subarray(off,off+n)));if(injectChange&&seen.filter(a=>a==='r+').length===1)files.get(p)[0]=0;cb();},
  close:(p,cb)=>cb(),
  read:(p,b,off,n,pos,cb)=>{const src=files.get(p);src.copy(b,off,pos,pos+n);cb(null,n);},
  fstat:(p,cb)=>cb(null,stat(p)),
  unlink:(p,cb)=>{assert.equal(p,file);seen.push('unlink');files.delete(p);cb();},
  rmdir:(p,cb)=>{assert.equal(p,dir);assert.equal(files.size,0);seen.push('rmdir');dirs.delete(p);cb();}
 };
 return {s,dirs,files,seen};
}

test('canary creates, overwrites, restores, deletes and verifies cleanup',async()=>{
 const x=fake();const res=await executeSftpCanary(x.s,root,CANARY_APPROVAL);
 assert.deepEqual([res.uploaded,res.overwritten,res.restored,res.deleted,res.cleanup_verified],[true,true,true,true,true]);
 assert.equal(x.files.size,0);assert.deepEqual([...x.dirs],[root]);
 assert.deepEqual(x.seen.filter(a=>a!=='r'),['mkdir','wx','r+','r+','unlink','rmdir']);
});
test('will not write without approval or when any pre-existing fixture is present',async()=>{
 const x=fake({fixtureExists:true});await assert.rejects(executeSftpCanary(x.s,root,'wrong'),{code:'CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(executeSftpCanary(x.s,root,CANARY_APPROVAL),{code:'CANARY_FIXTURE_ALREADY_EXISTS'});
 assert.equal(x.files.get(file).toString(),'untouched');assert.equal(x.seen.length,0);
});
test('hash failure stops before cleanup instead of deleting unexpected bytes',async()=>{
 const x=fake({injectChange:true});await assert.rejects(executeSftpCanary(x.s,root,CANARY_APPROVAL),{code:'CANARY_STOPPED_CHECK_OWN_FIXTURE'});
 assert.ok(!x.seen.includes('unlink'));assert.ok(x.files.has(file));
});

test('over a real local SFTP connection the approved fixture is the only object changed',async()=>{
 const {default:ssh2}=await import('ssh2');
 const {createHash}=await import('node:crypto');
 const {createSftpReader}=await import('../src/sftp-read.mjs');
 const pair=ssh2.utils.generateKeyPairSync('ed25519'),userKey=ssh2.utils.generateKeyPairSync('ed25519');
 const serverKey=ssh2.utils.parseKey(pair.public).getPublicSSH(),clientKey=ssh2.utils.parseKey(userKey.public);
 const identity={domain:CANARY_PLAN.site,parent:'concept-webactueel-4.com',order:10,account:'u123',root:'/home/u123/domains/concept-webactueel-4.com/public_html/test'};
 const remoteDir=identity.root+'/'+CANARY_PLAN.directory,remoteFile=remoteDir+'/'+CANARY_PLAN.file;
 const {STATUS_CODE:CODE,OPEN_MODE:F}=ssh2.utils.sftp;
 const handle=Buffer.from('fixture'), clients=new Set();
 let folder=false,body=null,writes=0;
 const server=new ssh2.Server({hostKeys:[pair.private]},conn=>{
  clients.add(conn);conn.on('error',()=>{});conn.once('close',()=>clients.delete(conn));
  conn.on('authentication',ctx=>{
   if(ctx.method!=='publickey'||ctx.username!==identity.account||!ctx.key.data.equals(clientKey.getPublicSSH()))return ctx.reject(['publickey']);
   if(ctx.signature&&!clientKey.verify(ctx.blob,ctx.signature,ctx.hashAlgo))return ctx.reject(['publickey']);
   ctx.accept();
  });
  conn.on('ready',()=>conn.on('session',accept=>accept().on('sftp',accept=>{
   const f=accept();const fileAttr=()=>({mode:0o100600,size:body.length,mtime:10,atime:10});
   f.on('REALPATH',(id,p)=>[identity.root,remoteDir,remoteFile].includes(p)?f.name(id,[{filename:p,longname:p,attrs:{}}]):f.status(id,CODE.NO_SUCH_FILE));
   f.on('LSTAT',(id,p)=>p===remoteDir&&folder?f.attrs(id,{mode:0o40700,size:0}):p===remoteFile&&body!==null?f.attrs(id,fileAttr()):f.status(id,CODE.NO_SUCH_FILE));
   f.on('MKDIR',(id,p,a)=>{if(p!==remoteDir||folder||(a.mode&0o777)!==0o700)return f.status(id,CODE.PERMISSION_DENIED);folder=true;f.status(id,CODE.OK);});
   f.on('OPEN',(id,p,flags,a)=>{
    if(p!==remoteFile||!folder)return f.status(id,CODE.PERMISSION_DENIED);
    if(flags&F.EXCL){if(body!==null||(a.mode&0o777)!==0o600)return f.status(id,CODE.PERMISSION_DENIED);body=Buffer.alloc(0);}
    if(body===null)return f.status(id,CODE.NO_SUCH_FILE);f.handle(id,handle);
   });
   f.on('WRITE',(id,h,off,data)=>{if(!h.equals(handle)||off!==0)return f.status(id,CODE.PERMISSION_DENIED);writes++;body=Buffer.from(data);f.status(id,CODE.OK);});
   f.on('READ',(id,h,off,n)=>h.equals(handle)?f.data(id,body.subarray(off,off+n)):f.status(id,CODE.FAILURE));
   f.on('FSTAT',(id,h)=>h.equals(handle)?f.attrs(id,fileAttr()):f.status(id,CODE.FAILURE));
   f.on('CLOSE',id=>f.status(id,CODE.OK));
   f.on('REMOVE',(id,p)=>{if(p!==remoteFile)return f.status(id,CODE.PERMISSION_DENIED);body=null;f.status(id,CODE.OK);});
   f.on('RMDIR',(id,p)=>{if(p!==remoteDir||body!==null)return f.status(id,CODE.PERMISSION_DENIED);folder=false;f.status(id,CODE.OK);});
  })));
 });
 await new Promise((ok,no)=>{server.once('error',no);server.listen(0,'127.0.0.1',ok);});
 try{
  const cFactory=()=>{const c=new ssh2.Client(),connect=c.connect.bind(c); c.connect=o=>connect({...o,host:'127.0.0.1',port:server.address().port});return c;};
  const conf={...identity,pin:createHash('sha256').update(serverKey).digest(),ip:'1.1.1.1',privateKey:Buffer.from(userKey.private),files:new Set(['license.txt'])};
  const reader=createSftpReader({bindings:new Map([[identity.domain,conf]]),provider:{resolve:async()=>identity},clientFactory:cFactory,canaryEnabled:true});
  await assert.rejects(reader.runCanary(identity.parent,CANARY_APPROVAL),{code:'CANARY_APPROVAL_REQUIRED'});
  assert.equal((await reader.runCanary(identity.domain,CANARY_APPROVAL)).status,'SFTP_CANARY_PASS');
  assert.equal(writes,3);assert.equal(body,null);assert.equal(folder,false);
  await assert.rejects(reader.runCanary(identity.domain,CANARY_APPROVAL),{code:'CANARY_ALREADY_ATTEMPTED'});
 }finally{for(const c of clients)c.end();await new Promise(ok=>server.close(ok));}
});
test('already installed app can apply only the canonical SFTP canary plan',async()=>{
 const {handler}=await import('../src/server.mjs');
 let calls=[];
 const run=handler({provider:{},storage:{apply:async()=>({normal:true})},policies:new Map(),
  sftp:{runCanary:async(site,hash)=>{calls.push([site,hash]);return {invoked:true};}}});
 const actor={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 const args={plan_id:'sftp-write-canary-v1',approval_sha256:CANARY_APPROVAL,site:CANARY_PLAN.site,path:CANARY_PLAN.directory+'/'+CANARY_PLAN.file};
 await assert.rejects(run('apply_file_plan',args,{...actor,scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(run('apply_file_plan',{...args,site:'concept-webactueel-4.com'},actor),{code:'CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(run('apply_file_plan',{...args,path:'anything.txt'},actor),{code:'CANARY_APPROVAL_REQUIRED'});
 await assert.rejects(run('apply_file_plan',{...args,approval_sha256:'wrong'},actor),{code:'CANARY_APPROVAL_REQUIRED'});
 assert.equal(calls.length,0);
 assert.equal((await run('apply_file_plan',args,actor)).invoked,true);
 assert.deepEqual(calls,[[CANARY_PLAN.site,CANARY_APPROVAL]]);
 assert.equal((await run('apply_file_plan',{...args,plan_id:'ordinary-plan'},actor)).normal,true);
});
