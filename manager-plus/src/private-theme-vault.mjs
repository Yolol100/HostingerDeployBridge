import fs from 'node:fs/promises';
import {constants,createReadStream,createWriteStream} from 'node:fs';
import {createHash,randomBytes} from 'node:crypto';
import path from 'node:path';
import {Transform} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {need} from './security.mjs';
import {withPrivateArchiveLock} from './private-archive-lock.mjs';

const token=/^[A-Za-z0-9_-]{43}$/, cap=784*1024*1024, ttl=5*60_000;
const ownerId=/^[0-9]{1,20}$/;

export function createPrivateThemeVault({root,owner,now=Date.now,sweepIntervalMs=30_000}){
 need(typeof root==='string'&&path.isAbsolute(root)&&path.normalize(root)===root&&root!=='/'&&ownerId.test(owner),'ARCHIVE_VAULT_CONFIG');
 const base=path.join(root,'theme-verification');
 const lock=path.join(base,'writer.flock');
 need(Number.isSafeInteger(sweepIntervalMs)&&sweepIntervalMs>=10&&sweepIntervalMs<=60_000,'ARCHIVE_VAULT_CONFIG');
 async function directory(){
  const r=await fs.lstat(root);
  const privateDir=s=>s.isDirectory()&&s.uid===process.getuid()&&(s.mode&0o77)===0;
  need(privateDir(r)&&await fs.realpath(root)===root,'ARCHIVE_VAULT_ROOT');
  try{await fs.mkdir(base,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}
  need(privateDir(await fs.lstat(base))&&await fs.realpath(base)===base,'ARCHIVE_VAULT_ROOT');
 }
 async function read(id){
  need(typeof id==='string'&&token.test(id),'ARCHIVE_RECEIPT_INVALID');
  const job=path.join(base,id);
  const d=await fs.lstat(job);
  need(d.isDirectory()&&d.uid===process.getuid()&&(d.mode&0o77)===0&&await fs.realpath(job)===job,'ARCHIVE_RECEIPT_INVALID');
  const f=await fs.open(path.join(job,'receipt.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
   const st=await f.stat();need(st.isFile()&&st.uid===process.getuid()&&(st.mode&0o77)===0&&st.size<=2048,'ARCHIVE_RECEIPT_INVALID');
   const a=JSON.parse(await f.readFile('utf8'));
   need(a?.subject===owner&&Number.isSafeInteger(a.size_bytes)&&a.size_bytes>0&&a.size_bytes<=cap&&
    /^[0-9a-f]{64}$/.test(a.sha256)&&Number.isSafeInteger(a.expires_at),'ARCHIVE_RECEIPT_INVALID');
   return a;
  }finally{await f.close();}
 }
 async function prune(signal){
  const all=await fs.readdir(base,{withFileTypes:true});
  for(const e of all){
   if(!e.isDirectory()||!token.test(e.name))continue;
   const full=path.join(base,e.name);
   const st=await fs.lstat(full);
   if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o77)!==0)continue;
   const expired=await read(e.name).then(record=>record.expires_at<=now(),()=>st.mtimeMs+ttl<=now());
   if(expired){signal.throwIfAborted();await fs.rm(full,{recursive:true,force:true});}
  }
 }
 async function describe(id,subject){
  need(subject===owner,'INSUFFICIENT_SCOPE');await directory();
  const a=await read(id);need(a.expires_at>now(),'ARCHIVE_RECEIPT_EXPIRED');return a;
 }
 async function open(id,subject){
  const a=await describe(id,subject);
  const handle=await fs.open(path.join(base,id,'theme.zip'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
   const before=await handle.stat();
   need(before.isFile()&&before.uid===process.getuid()&&(before.mode&0o777)===0o400&&before.size===a.size_bytes&&before.ino===a.inode&&before.dev===a.device&&before.mtimeMs===a.mtime,'ARCHIVE_RECEIPT_CHANGED');
   return {...a,stream:handle.createReadStream()};
  }catch(e){await handle.close();throw e;}
 }
 async function withLock(operation){
  await directory();return withPrivateArchiveLock(lock,operation);
 }
 async function saveLocked(file,{size_bytes,sha256,signal},lockSignal){
  let job,committed=false;
  try{
   need(Number.isSafeInteger(size_bytes)&&size_bytes>0&&size_bytes<=cap&&/^[0-9a-f]{64}$/.test(sha256),'ARCHIVE_RECEIPT_INVALID');
   lockSignal.throwIfAborted();
   const free=await fs.statfs(base,{bigint:true});
   need(free.bavail*free.bsize>=BigInt(size_bytes)+32n*1024n*1024n,'ARCHIVE_VAULT_CAPACITY');
   const id=randomBytes(32).toString('base64url');
   job=path.join(base,id);lockSignal.throwIfAborted();await fs.mkdir(job,{mode:0o700});
   const zip=path.join(job,'theme.zip');
   const hash=createHash('sha256');let bytes=0;
   const meter=new Transform({transform(b,_e,cb){bytes+=b.length;if(bytes>size_bytes)return cb(Error('ARCHIVE_RECEIPT_CHANGED'));hash.update(b);cb(null,b);}});
   await pipeline(createReadStream(file,{flags:constants.O_RDONLY|constants.O_NOFOLLOW}),meter,createWriteStream(zip,{flags:'wx',mode:0o600}),{signal:signal?AbortSignal.any([signal,lockSignal]):lockSignal});
   need(bytes===size_bytes&&hash.digest('hex')===sha256,'ARCHIVE_RECEIPT_CHANGED');
   await fs.chmod(zip,0o400);
   const st=await fs.stat(zip);
   const a={subject:owner,sha256,size_bytes,expires_at:now()+ttl,inode:st.ino,device:st.dev,mtime:st.mtimeMs};
   lockSignal.throwIfAborted();
   await fs.writeFile(path.join(job,'receipt.json'),JSON.stringify(a),{flag:'wx',mode:0o600});
   committed=true;return id;
  }finally{if(job&&!committed)await fs.rm(job,{recursive:true,force:true});}
 }
 async function runJob(operation){
  return withLock(async signal=>{
   await prune(signal);
   need(!(await fs.readdir(base)).some(n=>token.test(n)),'ARCHIVE_VAULT_BUSY');
   let used=false;
   return operation((file,opts)=>{
    need(!used,'ARCHIVE_VAULT_BUSY');used=true;return saveLocked(file,opts,signal);
   },signal);
  });
 }
 function save(file,opts){return runJob(put=>put(file,opts));}
 async function discard(id,subject){
  need(subject===owner,'INSUFFICIENT_SCOPE');
  return withLock(async signal=>{
   const record=await read(id);
   need(record.subject===subject,'INSUFFICIENT_SCOPE');
   signal.throwIfAborted();
   await fs.rm(path.join(base,id),{recursive:true,force:true});
  });
 }
 const sweep=()=>withLock(prune);
 let sweepRunning=false;
 const runSweep=async()=>{
  if(sweepRunning)return;
  sweepRunning=true;
  try{await sweep();}catch{}finally{sweepRunning=false;}
 };
 const timer=setInterval(runSweep,sweepIntervalMs);timer.unref();
 return {describe,open,save,runJob,discard,sweep,stopSweep:()=>clearInterval(timer)};
}
