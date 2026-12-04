import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {GateError,need,obj,sha} from './security.mjs';

const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const TTL=7*24*60*60,MAX_RECORDS=64,MAX_BYTES=2048;
const slotName=i=>'slot-'+i.toString(16).padStart(2,'0');
const slotFor=id=>{const i=Number.parseInt(id.slice(0,2),16);need(i<MAX_RECORDS,'INVALID_PRIVATE_STATE_PROBE_ID');return slotName(i)};
const same=(a,b)=>['dev','ino','mode','uid','gid','nlink','size','mtimeMs'].every(k=>a[k]===b[k]);
const clock=()=>Math.floor(Date.now()/1000);
async function syncDir(dir){
 const h=await fs.open(dir,FC.O_RDONLY|FC.O_DIRECTORY|FC.O_NOFOLLOW);
 try{await h.sync()}finally{await h.close()}
}
// No website mutation. A probe is a bounded private marker, never a file
// approval, lease, or assertion that the storage provider is durable.
export function createProductionStateProbe({storage,now=clock}){
 need(storage&&typeof storage.scope==='function'&&typeof storage.preflight==='function'&&typeof storage.privateState==='function'&&typeof storage.stateDir==='string','INVALID_PRIVATE_STATE_PROBE_CONFIG');
 const root=storage.stateDir,dir=path.join(root,'worker-state-probes'),instance=randomUUID();
 const uid=()=>{need(typeof process.getuid==='function'&&process.getuid()!==0,'NONROOT_POSIX_RUNTIME_REQUIRED');return process.getuid()};
 async function privateDirectory(create){
  need(storage.stateDir===root,'PRIVATE_STATE_PROBE_ROOT_CHANGED');
  const state=await storage.privateState();
  if(create){try{await fs.mkdir(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}await syncDir(root)}
  let st;try{st=await fs.lstat(dir)}catch(e){if(e.code==='ENOENT')throw new GateError('PRIVATE_STATE_PROBE_NOT_FOUND');throw e}
  need(st.isDirectory()&&!st.isSymbolicLink()&&st.uid===uid()&&(st.mode&0o077)===0&&st.dev===state.dev&&await fs.realpath(dir)===dir,'UNSAFE_PRIVATE_STATE_PROBE_DIRECTORY');
  return st;
 }
 async function target(subject,args){
  const scope=await storage.scope(args.site,args.path);
  const preflight=await storage.preflight(args.site,args.path);
  need(preflight.local_access_checks_passed===true&&preflight.website_changed===false&&preflight.write_access_verified===false&&(await storage.scope(args.site,args.path)).identity===scope.identity,'PRIVATE_STATE_PROBE_TARGET_CHANGED');
  return {subject_sha256:sha(Buffer.from(subject)),site:args.site,path_sha256:sha(Buffer.from(args.path)),target_sha256:scope.identity};
 }
 function checkRecord(st,dirStat){need(st.isFile()&&!st.isSymbolicLink()&&st.uid===uid()&&st.dev===dirStat.dev&&st.nlink===1&&(st.mode&0o077)===0&&st.size<=MAX_BYTES,'UNSAFE_PRIVATE_STATE_PROBE_RECORD')}
 return async function probe(action,args,subject){
  const begin=action==='production_state_probe_begin';
  need(begin||action==='production_state_probe_verify','UNKNOWN_PRIVATE_STATE_PROBE_ACTION');
  obj(args,begin?['site','path']:['site','path','probe_id','probe_sha256']);
  if(!begin)need(typeof args.probe_id==='string'&&UUID.test(args.probe_id)&&typeof args.probe_sha256==='string'&&HASH.test(args.probe_sha256),'INVALID_PRIVATE_STATE_PROBE_ID');
  const bound=await target(subject,args),t=now();need(Number.isSafeInteger(t),'INVALID_PRIVATE_STATE_PROBE_CLOCK');
  const dirStat=await privateDirectory(begin);
  if(begin){
   const entries=await fs.readdir(dir),slots=Array.from({length:MAX_RECORDS},(_,i)=>slotName(i));
   need(entries.every(v=>slots.includes(v)),'UNEXPECTED_PRIVATE_STATE_PROBE_ENTRY');
   // Exactly 64 possible files, even across concurrent processes. An incomplete
   // write retains its occupied slot for operator review; never overwrite it.
   for(let i=0;i<MAX_RECORDS;i++){
    const name=slots[i];if(entries.includes(name))continue;
    const id=name.slice(-2)+randomUUID().slice(2),file=path.join(dir,name);
    const record={schema:1,id,...bound,instance,created_at:t},data=Buffer.from(JSON.stringify(record));
    let h;try{h=await fs.open(file,FC.O_CREAT|FC.O_EXCL|FC.O_WRONLY|FC.O_NOFOLLOW,0o600)}
    catch(e){if(e.code==='EEXIST')continue;throw e}
    try{checkRecord(await h.stat(),dirStat);await h.writeFile(data);await h.sync();checkRecord(await h.stat(),dirStat)}
    catch{throw new GateError('PRIVATE_STATE_PROBE_WRITE_UNCERTAIN')}
    finally{await h.close()}
    await syncDir(dir);
    return {status:'PRIVATE_STATE_MARKER_CREATED',probe_id:id,probe_sha256:sha(data),different_worker_instance:false,persistence_observed:false,website_changed:false,write_access_verified:false,replica_sharing_verified:false};
   }
   throw new GateError('PRIVATE_STATE_PROBE_CAPACITY_REQUIRES_REVIEW');
  }
  const file=path.join(dir,slotFor(args.probe_id));
  let h;try{h=await fs.open(file,FC.O_RDONLY|FC.O_NOFOLLOW)}catch(e){if(e.code==='ENOENT')throw new GateError('PRIVATE_STATE_PROBE_NOT_FOUND');throw e}
  let data;
  try{
   const st=await h.stat();checkRecord(st,dirStat);
   data=Buffer.alloc(st.size+1);let n=0;
   while(n<data.length){const r=await h.read(data,n,data.length-n,n);if(!r.bytesRead)break;n+=r.bytesRead}
   need(n===st.size&&same(st,await h.stat())&&same(st,await fs.lstat(file)),'PRIVATE_STATE_PROBE_RECORD_CHANGED');
   data=data.subarray(0,n);
  }finally{await h.close()}
  need(sha(data)===args.probe_sha256,'PRIVATE_STATE_PROBE_DIGEST_MISMATCH');
  let record;try{record=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data))}catch{throw new GateError('INVALID_PRIVATE_STATE_PROBE_RECORD')}
  obj(record,['schema','id','subject_sha256','site','path_sha256','target_sha256','instance','created_at']);
  need(record.schema===1&&record.id===args.probe_id&&UUID.test(record.instance)&&Number.isSafeInteger(record.created_at)&&record.created_at<=t&&t-record.created_at<=TTL,'PRIVATE_STATE_PROBE_EXPIRED_OR_INVALID');
  need(Object.entries(bound).every(([k,v])=>record[k]===v),'PRIVATE_STATE_PROBE_TARGET_MISMATCH');
  const different=record.instance!==instance;
  return {status:different?'PRIVATE_STATE_MARKER_OBSERVED_IN_DIFFERENT_INSTANCE':'PRIVATE_STATE_MARKER_OBSERVED_SAME_INSTANCE',probe_id:record.id,probe_sha256:args.probe_sha256,different_worker_instance:different,persistence_observed:different,website_changed:false,write_access_verified:false,replica_sharing_verified:false};
 };
}
