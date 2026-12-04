import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {GateError,need,obj,domain,relative,filePath,sha,httpsBytes} from './security.mjs';
import {providerRoot} from './provider.mjs';

const LIMIT=8*1024*1024, TEXT_LIMIT=64*1024, MAX_PLANS=32;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const within=(base,p)=>p===base||p.startsWith(base+'/');
const uid=()=>{need(typeof process.getuid==='function'&&process.getuid()!==0,'NONROOT_POSIX_RUNTIME_REQUIRED');return process.getuid();};
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bytes=v=>Buffer.from(JSON.stringify(v));
function abs(p){need(typeof p==='string'&&p.startsWith('/')&&p!=='/'&&path.posix.normalize(p)===p&&p.split('/').slice(1).every(s=>/^[A-Za-z0-9_.-]{1,255}$/.test(s)&&s!=='.'&&s!=='..'),'UNSAFE_ABSOLUTE_PATH');return p;}
function safeDir(s,owned){need(s.isDirectory()&&!s.isSymbolicLink(),'UNSAFE_DIRECTORY');if(owned)need(s.uid===uid()&&(s.mode&0o022)===0,'DIRECTORY_NOT_EXCLUSIVELY_OWNED');return s;}
async function ancestors(p,ownedFrom=null){
  abs(p);let cur='';let s;
  for(const v of p.slice(1).split('/')){cur+='/'+v;s=safeDir(await fs.lstat(cur),ownedFrom!==null&&within(ownedFrom,cur));}
  need(await fs.realpath(p)===p,'SYMLINK_OR_PATH_ALIAS');return s;
}
async function syncDir(p){let h=await fs.open(p,FC.O_RDONLY|FC.O_DIRECTORY|FC.O_NOFOLLOW);try{await h.sync();}finally{await h.close();}}
async function writePrivate(p,data){let h=await fs.open(p,'wx',0o600);try{await h.writeFile(data);await h.sync();}finally{await h.close();}}
async function readPrivate(p,max=LIMIT){let h=await fs.open(p,FC.O_RDONLY|FC.O_NOFOLLOW);try{const a=await h.stat();need(a.isFile()&&a.uid===uid()&&(a.mode&0o077)===0&&a.nlink===1&&a.size<=max,'UNSAFE_PRIVATE_RECORD');const data=await h.readFile();need(data.length===a.size&&data.length<=max,'PRIVATE_RECORD_CHANGED');return data;}finally{await h.close();}}
const meta=(s,data)=>({sha256:sha(data),size:data.length,mode:s.mode&0o777,uid:s.uid,gid:s.gid,dev:s.dev,ino:s.ino,mtime:s.mtimeMs});
function sameStat(a,b){return ['dev','ino','mode','uid','gid','size','mtimeMs','nlink'].every(k=>a[k]===b[k]);}

export function stagingPolicies(rows){
  need(Array.isArray(rows)&&rows.length<=1000,'INVALID_STAGING_POLICY');const out=new Map();
  for(const p of rows){obj(p,['site','parent','root','prefixes','allowCreate','allowCache']);domain(p.site);domain(p.parent);
    need(p.site!==p.parent&&p.site.endsWith('.'+p.parent)&&!out.has(p.site),'INVALID_STAGING_TARGET');providerRoot(p.root);abs(p.root);
    need(Array.isArray(p.prefixes)&&p.prefixes.length>=1&&p.prefixes.length<=100&&typeof p.allowCreate==='boolean'&&typeof p.allowCache==='boolean','INVALID_STAGING_POLICY');
    p.prefixes.forEach(v=>relative(v));out.set(p.site,Object.freeze({...p,prefixes:[...new Set(p.prefixes)].sort()}));}
  return out;
}

export class ScopedStorage {
  constructor({provider,policies,stateDir,enabled=false,downloadHosts=[],download=httpsBytes,now=()=>Date.now()}){
    this.provider=provider;this.policies=policies;this.enabled=enabled===true;this.stateDir=stateDir;this.downloadHosts=downloadHosts;this.download=download;this.now=now;
  }
  async scope(site,rel=null){
    const r=await this.provider.resolve(domain(site));const p=this.policies.get(site);
    need(r.domain===site&&p&&r.parent===p.parent&&r.root===p.root&&r.relativeRoot&&within(r.parentRoot,r.root)&&r.root!==r.parentRoot,'STAGING_POLICY_OR_MAPPING_MISMATCH');
    if(rel!==null){filePath(rel);need(p.prefixes.some(v=>within(v,rel)),'FILE_OUTSIDE_APPROVED_PREFIX');}
    return {site:r,policy:p,identity:sha(bytes({r,p}))};
  }
  async privateState(){
    need(this.enabled&&typeof this.stateDir==='string','LOCAL_WRITES_NOT_ENABLED');abs(this.stateDir);
    need(!this.stateDir.split('/').some(x=>['public_html','htdocs','www','public'].includes(x.toLowerCase())),'STATE_DIRECTORY_IN_WEB_ROOT');
    const s=await ancestors(this.stateDir,this.stateDir);need((s.mode&0o077)===0,'STATE_DIRECTORY_NOT_PRIVATE');return s;
  }
  async locate(scope,rel){
    await this.privateState();filePath(rel);need(scope.policy.prefixes.some(v=>within(v,rel)),'FILE_OUTSIDE_APPROVED_PREFIX');
    const root=abs(scope.site.root),parentRoot=abs(scope.site.parentRoot);need(!within(parentRoot,this.stateDir)&&!within(this.stateDir,parentRoot),'OVERLAPPING_STATE_AND_SITE');
    await ancestors(root,root);const full=path.posix.join(root,rel);need(within(root,full),'UNSAFE_PATH');
    const parent=await ancestors(path.posix.dirname(full),root);return {full,parent};
  }
  async snapshot(scope,rel){
    const {full,parent}=await this.locate(scope,rel);let a;
    try{a=await fs.lstat(full);}catch(e){if(e.code==='ENOENT')return {data:null,meta:null,parent};throw e;}
    need(a.isFile()&&!a.isSymbolicLink()&&a.nlink===1&&a.uid===uid()&&(a.mode&0o7022)===0&&a.size<=LIMIT,'UNSAFE_TARGET_FILE');
    const h=await fs.open(full,FC.O_RDONLY|FC.O_NOFOLLOW);try{
      const s=await h.stat();need(sameStat(a,s),'FILE_CHANGED_DURING_READ');
      const data=Buffer.alloc(s.size+1);let n=0;while(n<data.length){const r=await h.read(data,n,data.length-n,n);if(!r.bytesRead)break;n+=r.bytesRead;}
      need(n===s.size&&sameStat(s,await h.stat())&&sameStat(s,await fs.lstat(full)),'FILE_CHANGED_DURING_READ');
      const exact=data.subarray(0,n);return {data:exact,meta:meta(s,exact),parent};
    }finally{await h.close();}
  }
  async readText(site,rel){
    const sc=await this.scope(site,rel);const r=await this.snapshot(sc,rel);need(r.data!==null&&r.data.length<=TEXT_LIMIT,'FILE_MISSING_OR_TOO_LARGE');
    const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(r.data);need(Buffer.from(text).equals(r.data),'NOT_EXACT_UTF8');
    return {site,path:rel,sha256:r.meta.sha256,size_bytes:r.meta.size,content:text,exact_bytes_verified:true};
  }
  async inspectAttachment(file){
    obj(file,['download_url','file_id'],['mime_type','file_name']);
    need(typeof file.file_id==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(file.file_id),'INVALID_FILE_REFERENCE');
    need(this.downloadHosts.length>0,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
    const data=await this.download(file.download_url,{hosts:this.downloadHosts,limit:LIMIT,statuses:[200]});
    need(Buffer.isBuffer(data)&&data.length<=LIMIT,'INVALID_ATTACHMENT_BYTES');
    return {status:'ATTACHMENT_BYTES_RECEIVED',size_bytes:data.length,sha256:sha(data),website_changed:false};
  }
  async prepareAttachment(subject,args){
    obj(args,['site','path','operation','file']);const file=obj(args.file,['download_url','file_id'],['mime_type','file_name']);
    need(typeof file.file_id==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(file.file_id),'INVALID_FILE_REFERENCE');
    need(this.downloadHosts.length>0,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
    const sc=await this.scope(args.site,args.path);await this.locate(sc,args.path);
    // Validate before any external download; the supplied name is never a path.
    need(args.operation==='replace'||args.operation==='create','INVALID_OPERATION');
    const data=await this.download(file.download_url,{hosts:this.downloadHosts,limit:LIMIT,statuses:[200]});
    return this.prepare(subject,args.site,args.path,args.operation,data);
  }
  async prepareText(subject,args){
    obj(args,['site','path','expected_sha256','text']);need(typeof args.text==='string'&&Buffer.byteLength(args.text)<=TEXT_LIMIT&&HASH.test(args.expected_sha256),'INVALID_TEXT_CHANGE');
    return this.prepare(subject,args.site,args.path,'replace',Buffer.from(args.text),args.expected_sha256);
  }
  async prepareDelete(subject,args){
    obj(args,['site','path','expected_sha256']);need(typeof args.expected_sha256==='string'&&HASH.test(args.expected_sha256),'INVALID_DELETE_BASELINE');
    return this.prepare(subject,args.site,args.path,'delete',null,args.expected_sha256);
  }
  filePlanTransport(){return 'local_atomic';}
  validateFilePlanTransport(plan){
    need((plan.transport??'local_atomic')==='local_atomic','INVALID_FILE_PLAN_TRANSPORT');
  }
  async filePlanWriter(x,_authorization){
    this.validateFilePlanTransport(x.plan);
    return ()=>this.put(x.sc,x.plan.path,x.next,x.plan.before,x.plan.after);
  }
  async prepare(subject,site,rel,operation,data,expected=null){
    const deleting=operation==='delete';
    need(typeof subject==='string'&&subject.length>0&&(deleting?data===null&&typeof expected==='string'&&HASH.test(expected):Buffer.isBuffer(data)&&data.length<=LIMIT&&['replace','create'].includes(operation)),'INVALID_PLAN_PAYLOAD');
    const sc=await this.scope(site,rel), state=await this.privateState(),old=await this.snapshot(sc,rel);
    need(old.parent.dev===state.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');
    if(deleting)need(sc.policy.allowDelete===true&&old.data!==null,'DELETE_NOT_AUTHORIZED_OR_FILE_MISSING');
    else if(operation==='replace')need(old.data!==null,'REPLACE_REQUIRES_EXISTING_FILE');
    else need(sc.policy.allowCreate&&old.data===null,'CREATE_NOT_ALLOWED_OR_FILE_EXISTS');
    if(expected!==null)need(old.meta?.sha256===expected,'BASELINE_DIGEST_MISMATCH');
    const after=deleting?null:sha(data);if(!deleting)need(old.meta?.sha256!==after,'NO_CHANGE');
    const count=(await fs.readdir(this.stateDir)).filter(n=>UUID.test(n)).length;need(count<MAX_PLANS,'PRIVATE_PLAN_STORAGE_LIMIT');
    const id=randomUUID(),dir=path.join(this.stateDir,id);await fs.mkdir(dir,{mode:0o700});
    const plan={schema:1,id,subject:sha(subject),site,path:rel,operation,transport:this.filePlanTransport(operation,data),target:sc.identity,before:old.meta,after:deleting?null:{sha256:after,size:data.length,mode:old.meta?.mode??0o644,uid:uid(),gid:old.meta?.gid??old.parent.gid},created_at:this.now(),expires_at:this.now()+3600000};
    if(!deleting)await writePrivate(path.join(dir,'new.bin'),data);if(old.data!==null)await writePrivate(path.join(dir,'old.bin'),old.data);
    const raw=bytes(plan);await writePrivate(path.join(dir,'plan.json'),raw);await writePrivate(path.join(dir,'state.json'),bytes({status:'prepared'}));await syncDir(dir);await syncDir(this.stateDir);
    if(!deleting)need(sha(await readPrivate(path.join(dir,'new.bin')))===after,'PAYLOAD_VERIFY_FAILED');
    if(old.data!==null)need(sha(await readPrivate(path.join(dir,'old.bin')))===old.meta.sha256,'BACKUP_VERIFY_FAILED');
    return {status:'PLAN_PREPARED_NO_WEBSITE_WRITE',site,path:rel,operation,transport:plan.transport,plan_id:id,approval_sha256:sha(raw),before_sha256:old.meta?.sha256??null,after_sha256:after,size_bytes:deleting?0:data.length,expires_at:plan.expires_at};
  }
  async prepareMove(subject,args){
    obj(args,['site','path','destination','expected_sha256']);
    need(typeof subject==='string'&&subject.length>0&&typeof args.expected_sha256==='string'&&HASH.test(args.expected_sha256)&&args.path!==args.destination,'INVALID_MOVE_PLAN');
    const sc=await this.scope(args.site,args.path),destScope=await this.scope(args.site,args.destination);
    need(sc.identity===destScope.identity&&sc.policy.allowMove===true,'MOVE_NOT_AUTHORIZED');
    const state=await this.privateState(),source=await this.snapshot(sc,args.path),destination=await this.snapshot(sc,args.destination);
    need(source.data!==null&&source.meta.sha256===args.expected_sha256,'BASELINE_DIGEST_MISMATCH');
    need(destination.meta===null,'MOVE_DESTINATION_EXISTS');
    need(source.parent.dev===state.dev&&destination.parent.dev===state.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');
    const count=(await fs.readdir(this.stateDir)).filter(n=>UUID.test(n)).length;need(count<MAX_PLANS,'PRIVATE_PLAN_STORAGE_LIMIT');
    const id=randomUUID(),dir=path.join(this.stateDir,id);await fs.mkdir(dir,{mode:0o700});
    const plan={schema:1,id,subject:sha(subject),site:args.site,path:args.path,operation:'move',destination:args.destination,target:sc.identity,before:source.meta,after:{sha256:source.meta.sha256,size:source.meta.size,mode:source.meta.mode,uid:source.meta.uid,gid:source.meta.gid},created_at:this.now(),expires_at:this.now()+3600000};
    await writePrivate(path.join(dir,'old.bin'),source.data);
    const raw=bytes(plan);await writePrivate(path.join(dir,'plan.json'),raw);await writePrivate(path.join(dir,'state.json'),bytes({status:'prepared'}));await syncDir(dir);await syncDir(this.stateDir);
    need(sha(await readPrivate(path.join(dir,'old.bin')))===source.meta.sha256,'BACKUP_VERIFY_FAILED');
    return {status:'PLAN_PREPARED_NO_WEBSITE_WRITE',site:plan.site,path:plan.path,destination:plan.destination,operation:'move',plan_id:id,approval_sha256:sha(raw),before_sha256:source.meta.sha256,after_sha256:source.meta.sha256,expires_at:plan.expires_at};
  }
  async load(subject,args){
    obj(args,['plan_id','approval_sha256','site','path'],['destination']);need(typeof args.plan_id==='string'&&UUID.test(args.plan_id)&&typeof args.approval_sha256==='string'&&HASH.test(args.approval_sha256),'INVALID_PLAN_ID_OR_APPROVAL');
    await this.privateState();const dir=path.join(this.stateDir,args.plan_id);const ds=await ancestors(dir,this.stateDir);need((ds.mode&0o077)===0,'UNSAFE_PLAN_DIRECTORY');
    const raw=await readPrivate(path.join(dir,'plan.json'),64*1024);need(sha(raw)===args.approval_sha256,'EXACT_PLAN_APPROVAL_REQUIRED');
    const plan=JSON.parse(raw);need(plan.schema===1&&plan.id===args.plan_id&&plan.subject===sha(subject)&&plan.site===args.site&&plan.path===args.path&&['replace','create','delete','move'].includes(plan.operation),'PLAN_OWNER_OR_TARGET_MISMATCH');
    const sc=await this.scope(plan.site,plan.path);need(sc.identity===plan.target,'TARGET_CHANGED_AFTER_PLAN');
    this.validateFilePlanTransport(plan);
    const deleting=plan.operation==='delete',moving=plan.operation==='move';
    if(deleting)need(sc.policy.allowDelete===true&&plan.before!==null&&plan.after===null,'DELETE_NOT_AUTHORIZED_OR_FILE_MISSING');
    if(moving){
      need(sc.policy.allowMove===true&&args.destination===plan.destination&&plan.destination!==plan.path&&plan.before!==null&&plan.after?.sha256===plan.before.sha256&&plan.after.size===plan.before.size,'MOVE_PLAN_TARGET_MISMATCH');
      const dest=await this.scope(plan.site,plan.destination);need(dest.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
    }else need(!Object.hasOwn(args,'destination'),'UNEXPECTED_MOVE_DESTINATION');
    const next=deleting||moving?null:await readPrivate(path.join(dir,'new.bin'));if(!deleting&&!moving)need(next.length===plan.after.size&&sha(next)===plan.after.sha256,'PAYLOAD_CHANGED_AFTER_PLAN');
    let old=null;if(plan.before!==null){old=await readPrivate(path.join(dir,'old.bin'));need(old.length===plan.before.size&&sha(old)===plan.before.sha256,'BACKUP_CORRUPT');}
    return {dir,plan,sc,next,old};
  }
  async getState(dir){return JSON.parse(await readPrivate(path.join(dir,'state.json'),64*1024));}
  async setState(dir,state){const tmp=path.join(dir,'journal-'+randomUUID());await writePrivate(tmp,bytes(state));await fs.rename(tmp,path.join(dir,'state.json'));await syncDir(dir);}
  async lock(sc,work){
    const p=path.join(this.stateDir,'lock-'+sha(sc.site.root));try{await fs.mkdir(p,{mode:0o700});}catch(e){if(e.code==='EEXIST')throw new GateError('SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR');throw e;}
    await syncDir(this.stateDir);let preserve=false;
    try{return await work(()=>{preserve=true;});}finally{if(!preserve){await fs.rmdir(p);await syncDir(this.stateDir);}}
  }
  async put(sc,rel,data,expected,wanted){
    const {full,parent}=await this.locate(sc,rel);const state=await this.privateState();need(state.dev===parent.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');
    const tmp=path.join(this.stateDir,'candidate-'+randomUUID());const h=await fs.open(tmp,'wx',0o600);let opened=true;
    try{
      await h.writeFile(data);let s=await h.stat();need(s.uid===wanted.uid,'FILE_OWNER_MISMATCH');if(s.gid!==wanted.gid)await h.chown(wanted.uid,wanted.gid);
      await h.chmod(wanted.mode);await h.sync();s=await h.stat();need(s.uid===wanted.uid&&s.gid===wanted.gid&&(s.mode&0o777)===wanted.mode&&s.size===data.length,'MODE_OR_OWNER_VERIFY_FAILED');
      await h.close();opened=false;
      const current=await this.snapshot(sc,rel);need(same(current.meta,expected),'FILE_CHANGED_BEFORE_REPLACEMENT');
      if(expected===null){await fs.link(tmp,full);await fs.unlink(tmp);}else await fs.rename(tmp,full);
      await syncDir(path.dirname(full));await syncDir(this.stateDir);
      const result=await this.snapshot(sc,rel);need(result.meta&&result.meta.sha256===sha(data)&&result.meta.size===data.length&&result.meta.mode===wanted.mode&&result.meta.uid===wanted.uid&&result.meta.gid===wanted.gid,'REPLACEMENT_READBACK_FAILED');return result.meta;
    }finally{if(opened)await h.close().catch(()=>{});await fs.unlink(tmp).catch(e=>{if(e.code!=='ENOENT')throw e;});}
  }
  async remove(sc,rel,expected){
    need(expected!==null,'DELETE_REQUIRES_BASELINE');
    const {full}=await this.locate(sc,rel);
    need(same((await this.snapshot(sc,rel)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
    await fs.unlink(full);await syncDir(path.dirname(full));
    need((await this.snapshot(sc,rel)).meta===null,'DELETE_READBACK_FAILED');
    return null;
  }
  async apply(subject,args,authorization){
    const x=await this.load(subject,args);const {plan,sc,dir,next}=x;
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='prepared'&&this.now()<=plan.expires_at,'PLAN_NOT_PREPARED_OR_EXPIRED');
      const live=await this.scope(plan.site,plan.path);need(live.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      const current=await this.snapshot(sc,plan.path);need(same(current.meta,plan.before),'BASELINE_CHANGED_AFTER_PLAN');
      if(plan.operation==='move')need((await this.snapshot(sc,plan.destination)).meta===null,'MOVE_DESTINATION_EXISTS');
      const writeFile=['create','replace'].includes(plan.operation)?await this.filePlanWriter(x,authorization):null;
      await this.setState(dir,{status:'applying'});
      try{
        if(plan.operation==='move'){
          const applied=await this.put(sc,plan.destination,x.old,null,plan.after);
          await this.remove(sc,plan.path,plan.before);
          need(same((await this.snapshot(sc,plan.destination)).meta,applied),'MOVE_READBACK_FAILED');
          await this.setState(dir,{status:'applied',applied});
          return {status:'MOVED_BYTES_AND_MODE_VERIFIED',site:plan.site,path:plan.path,destination:plan.destination,sha256:applied.sha256,plan_id:plan.id};
        }
        const deleting=plan.operation==='delete';
        const applied=deleting?await this.remove(sc,plan.path,plan.before):await writeFile();
        await this.setState(dir,{status:'applied',applied});return {status:deleting?'REMOVED_ABSENCE_VERIFIED':'APPLIED_BYTES_AND_MODE_VERIFIED',site:plan.site,path:plan.path,sha256:applied?.sha256??null,plan_id:plan.id,...(plan.transport==='hostinger_tus_https'?{transport:plan.transport}: {})};
      }
      catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async rollback(subject,args){
    const x=await this.load(subject,args);const {plan,sc,dir,old}=x;
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='applied'&&(plan.operation==='delete'?state.applied===null:state.applied),'PLAN_NOT_APPLIED');
      const live=await this.scope(plan.site,plan.path);need(live.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      const current=await this.snapshot(sc,plan.path);
      if(plan.operation==='move'){
        need(current.meta===null&&same((await this.snapshot(sc,plan.destination)).meta,state.applied),'ROLLBACK_CONFLICT');
      }else need(same(current.meta,state.applied),'ROLLBACK_CONFLICT');
      await this.setState(dir,{status:'rolling_back'});
      try{
        if(plan.operation==='move'){
          const restored=await this.put(sc,plan.path,old,null,plan.before);
          need(restored.sha256===plan.before.sha256,'ROLLBACK_VERIFY_FAILED');
          await this.remove(sc,plan.destination,state.applied);
        }else if(old!==null){const restored=await this.put(sc,plan.path,old,state.applied,plan.before);need(restored.sha256===plan.before.sha256,'ROLLBACK_VERIFY_FAILED');}
        else {const {full}=await this.locate(sc,plan.path);need(same((await this.snapshot(sc,plan.path)).meta,state.applied),'ROLLBACK_CONFLICT');await fs.unlink(full);await syncDir(path.dirname(full));need((await this.snapshot(sc,plan.path)).meta===null,'ROLLBACK_VERIFY_FAILED');}
        await this.setState(dir,{status:'rolled_back'});return {status:'ROLLED_BACK_VERIFIED',site:plan.site,path:plan.path,plan_id:plan.id};
      }catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async status(subject,args){const {dir,plan}=await this.load(subject,args);const s=await this.getState(dir);return {site:plan.site,path:plan.path,plan_id:plan.id,status:s.status};}
  async directoryScope(site,rel){
    relative(rel);const sc=await this.scope(site);
    need(sc.policy.allowDirectories===true&&sc.policy.prefixes.some(prefix=>prefix!==rel&&within(prefix,rel)),'DIRECTORY_NOT_AUTHORIZED');
    return sc;
  }
  async directoryLocation(sc,rel){
    relative(rel);need(sc.policy.allowDirectories===true&&sc.policy.prefixes.some(prefix=>prefix!==rel&&within(prefix,rel)),'DIRECTORY_NOT_AUTHORIZED');
    const state=await this.privateState(),root=abs(sc.site.root),parentRoot=abs(sc.site.parentRoot);
    need(!within(parentRoot,this.stateDir)&&!within(this.stateDir,parentRoot),'OVERLAPPING_STATE_AND_SITE');
    await ancestors(root,root);const full=path.posix.join(root,rel);need(within(root,full)&&full!==root,'UNSAFE_PATH');
    const parent=await ancestors(path.posix.dirname(full),root);
    need(parent.dev===state.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');return {full,parent};
  }
  async directorySnapshot(sc,rel){
    const {full,parent}=await this.directoryLocation(sc,rel);let before;
    try{before=await fs.lstat(full);}catch(e){if(e.code==='ENOENT')return {meta:null,parent};throw e;}
    safeDir(before,true);await ancestors(full,sc.site.root);need(before.dev===parent.dev,'DIRECTORY_FILESYSTEM_MISMATCH');
    const handle=await fs.opendir(full);let empty;try{empty=(await handle.read())===null;}finally{await handle.close();}
    need(sameStat(before,await fs.lstat(full)),'DIRECTORY_CHANGED_DURING_READ');
    const meta={mode:before.mode&0o777,uid:before.uid,gid:before.gid,dev:before.dev,ino:before.ino,mtime:before.mtimeMs,nlink:before.nlink,empty};
    return {meta,parent};
  }
  async inspectDirectory(site,rel){
    const sc=await this.directoryScope(site,rel),snapshot=await this.directorySnapshot(sc,rel);
    return {site,path:rel,exists:snapshot.meta!==null,empty:snapshot.meta?.empty??null,baseline_sha256:snapshot.meta===null?null:sha(bytes(snapshot.meta)),website_changed:false};
  }
  async prepareDirectory(subject,args){
    obj(args,['site','path','operation','expected_sha256']);
    need(typeof subject==='string'&&subject.length>0&&['mkdir','rmdir'].includes(args.operation),'INVALID_DIRECTORY_PLAN');
    const creating=args.operation==='mkdir';need(creating?args.expected_sha256===null:typeof args.expected_sha256==='string'&&HASH.test(args.expected_sha256),'INVALID_DIRECTORY_BASELINE');
    const sc=await this.directoryScope(args.site,args.path),old=await this.directorySnapshot(sc,args.path);
    if(creating)need(old.meta===null,'DIRECTORY_ALREADY_EXISTS');
    else need(old.meta?.empty===true&&sha(bytes(old.meta))===args.expected_sha256,'DIRECTORY_NONEMPTY_OR_BASELINE_CHANGED');
    const count=(await fs.readdir(this.stateDir)).filter(n=>UUID.test(n)).length;need(count<MAX_PLANS,'PRIVATE_PLAN_STORAGE_LIMIT');
    const id=randomUUID(),dir=path.join(this.stateDir,id);await fs.mkdir(dir,{mode:0o700});
    const plan={schema:2,id,subject:sha(subject),site:args.site,path:args.path,operation:args.operation,target:sc.identity,before:old.meta,after:creating?{mode:0o755,uid:uid(),gid:old.parent.gid}:null,created_at:this.now(),expires_at:this.now()+3600000};
    const raw=bytes(plan);await writePrivate(path.join(dir,'plan.json'),raw);await writePrivate(path.join(dir,'state.json'),bytes({status:'prepared'}));await syncDir(dir);await syncDir(this.stateDir);
    need(sha(await readPrivate(path.join(dir,'plan.json'),64*1024))===sha(raw),'DIRECTORY_PLAN_VERIFY_FAILED');
    return {status:'PLAN_PREPARED_NO_WEBSITE_WRITE',site:plan.site,path:plan.path,operation:plan.operation,plan_id:id,approval_sha256:sha(raw),before_sha256:old.meta===null?null:sha(bytes(old.meta)),expires_at:plan.expires_at};
  }
  async loadDirectory(subject,args){
    obj(args,['plan_id','approval_sha256','site','path']);need(typeof args.plan_id==='string'&&UUID.test(args.plan_id)&&typeof args.approval_sha256==='string'&&HASH.test(args.approval_sha256),'INVALID_PLAN_ID_OR_APPROVAL');
    await this.privateState();const dir=path.join(this.stateDir,args.plan_id),ds=await ancestors(dir,this.stateDir);need((ds.mode&0o077)===0,'UNSAFE_PLAN_DIRECTORY');
    const raw=await readPrivate(path.join(dir,'plan.json'),64*1024);need(sha(raw)===args.approval_sha256,'EXACT_PLAN_APPROVAL_REQUIRED');
    const plan=JSON.parse(raw);need(plan.schema===2&&plan.id===args.plan_id&&plan.subject===sha(subject)&&plan.site===args.site&&plan.path===args.path&&['mkdir','rmdir'].includes(plan.operation),'PLAN_OWNER_OR_TARGET_MISMATCH');
    const sc=await this.directoryScope(plan.site,plan.path);need(sc.identity===plan.target,'TARGET_CHANGED_AFTER_PLAN');return {dir,plan,sc};
  }
  async changeDirectory(sc,rel,expected,wanted){
    const {full}=await this.directoryLocation(sc,rel);
    need(same((await this.directorySnapshot(sc,rel)).meta,expected),'DIRECTORY_BASELINE_CHANGED');
    if(wanted===null){need(expected?.empty===true,'DIRECTORY_NOT_EMPTY');await fs.rmdir(full);await syncDir(path.dirname(full));need((await this.directorySnapshot(sc,rel)).meta===null,'DIRECTORY_READBACK_FAILED');return null;}
    need(expected===null&&wanted.uid===uid()&&Number.isInteger(wanted.mode)&&(wanted.mode&0o022)===0,'UNSAFE_DIRECTORY_MODE');
    await fs.mkdir(full,{mode:0o700});const created=await fs.lstat(full);
    need(created.isDirectory()&&created.uid===wanted.uid,'DIRECTORY_OWNER_MISMATCH');
    if(created.gid!==wanted.gid)await fs.chown(full,wanted.uid,wanted.gid);
    await fs.chmod(full,wanted.mode);await syncDir(full);await syncDir(path.dirname(full));
    const after=(await this.directorySnapshot(sc,rel)).meta;
    need(after?.empty===true&&after.uid===wanted.uid&&after.gid===wanted.gid&&after.mode===wanted.mode,'DIRECTORY_READBACK_FAILED');return after;
  }
  async applyDirectory(subject,args){
    const {dir,plan,sc}=await this.loadDirectory(subject,args);
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='prepared'&&this.now()<=plan.expires_at,'PLAN_NOT_PREPARED_OR_EXPIRED');
      const current=await this.directoryScope(plan.site,plan.path);need(current.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      need(same((await this.directorySnapshot(sc,plan.path)).meta,plan.before),'DIRECTORY_BASELINE_CHANGED');
      await this.setState(dir,{status:'applying'});
      try{const applied=await this.changeDirectory(sc,plan.path,plan.before,plan.after);await this.setState(dir,{status:'applied',applied});return {status:plan.operation==='mkdir'?'DIRECTORY_CREATED_VERIFIED':'EMPTY_DIRECTORY_REMOVED_VERIFIED',site:plan.site,path:plan.path,plan_id:plan.id};}
      catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async rollbackDirectory(subject,args){
    const {dir,plan,sc}=await this.loadDirectory(subject,args);
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='applied'&&(plan.operation==='rmdir'?state.applied===null:state.applied?.empty===true),'PLAN_NOT_APPLIED');
      const current=await this.directoryScope(plan.site,plan.path);need(current.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      need(same((await this.directorySnapshot(sc,plan.path)).meta,state.applied),'ROLLBACK_CONFLICT');
      await this.setState(dir,{status:'rolling_back'});
      try{await this.changeDirectory(sc,plan.path,state.applied,plan.before);await this.setState(dir,{status:'rolled_back'});return {status:'ROLLED_BACK_VERIFIED',site:plan.site,path:plan.path,plan_id:plan.id};}
      catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async directoryStatus(subject,args){
    const {dir,plan}=await this.loadDirectory(subject,args);const state=await this.getState(dir);return {site:plan.site,path:plan.path,plan_id:plan.id,status:state.status};
  }
  async clearCache(site,confirm){need(site===confirm,'CONFIRM_EXACT_SITE');const sc=await this.scope(site);need(sc.policy.allowCache,'CACHE_NOT_AUTHORIZED');return this.provider.clearCache(sc.site);}
}
