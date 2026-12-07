import {hasZipSignature, inspectZipDirectory, extractZipCanary, ZIP_CANARY_BYTES, extractVerifiedZipText, ZIP_TEXT_ARCHIVE_LIMIT, validZipTextMember} from './zip-inspection.mjs';
import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {GateError,need,obj,domain,relative,filePath,sha,httpsBytes,attachmentLinkDiagnostic} from './security.mjs';
import {providerRoot} from './provider.mjs';

const LIMIT=8*1024*1024, TEXT_LIMIT=64*1024, MAX_PLANS=32, MAX_ARCHIVED_PLANS=128;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
// File IDs are opaque provider metadata: never use them as a URL, path, key,
 // or authority. Only bound and validate the value as a single printable token.
function validAttachmentRef(v){return typeof v==='string'&&v.length>0&&v.length<=512&&!/[^!-~]/.test(v);}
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
export {ancestors,syncDir,writePrivate,readPrivate};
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
  async inspectAttachment(file,{inspectZip}={}){
    obj(file,['download_url','file_id'],['mime_type','file_name']);
    need(validAttachmentRef(file.file_id),'INVALID_FILE_REFERENCE');
    let data;
    try {
      need(this.downloadHosts.length>0,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
      data=await this.download(file.download_url,{hosts:this.downloadHosts,limit:LIMIT,statuses:[200]});
    } catch (error) {
      if (error instanceof GateError && ['FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED','UNAPPROVED_HTTPS_ORIGIN','INVALID_URL'].includes(error.code)) {
        error.attachmentDiagnostic=attachmentLinkDiagnostic(file.download_url,this.downloadHosts);
      }
      throw error;
    }
    need(Buffer.isBuffer(data)&&data.length<=LIMIT,'INVALID_ATTACHMENT_BYTES');
    const receipt={status:'ATTACHMENT_BYTES_RECEIVED',size_bytes:data.length,sha256:sha(data),website_changed:false};
    if(inspectZip===true)receipt.archive=await inspectZipDirectory(data);
    else if(inspectZip===undefined&&hasZipSignature(data)){
      try{receipt.archive=await inspectZipDirectory(data);}
      catch(error){
        if(!(error instanceof GateError))throw error;
        receipt.archive={status:'ZIP_DIRECTORY_NOT_INSPECTED',reason:error.code,entry_data_verified:false,extraction_performed:false};
      }
    }
    return receipt;
  }
  async extractAttachedZipCanary(file){
    obj(file,['download_url','file_id'],['mime_type','file_name']);
    need(validAttachmentRef(file.file_id),'INVALID_FILE_REFERENCE');
    need(this.downloadHosts.length>0,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
    const data=await this.download(file.download_url,{hosts:this.downloadHosts,limit:ZIP_CANARY_BYTES,statuses:[200]});
    return extractZipCanary(data);
  }
  async extractAttachedZipMember(file,member){
    need(validZipTextMember(member),'ZIP_TEXT_MEMBER_NOT_ALLOWED');
    obj(file,['download_url','file_id'],['mime_type','file_name']);
    need(validAttachmentRef(file.file_id),'INVALID_FILE_REFERENCE');
    need(this.downloadHosts.length>0,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
    return extractVerifiedZipText(await this.download(file.download_url,{hosts:this.downloadHosts,limit:ZIP_TEXT_ARCHIVE_LIMIT,statuses:[200]}),member);
  }
  async inspectAttachedZipMember(file,member){return (await this.extractAttachedZipMember(file,member)).receipt;}
  async prepareAttachment(subject,args){
    obj(args,['site','path','operation','file']);const file=obj(args.file,['download_url','file_id'],['mime_type','file_name']);
    need(validAttachmentRef(file.file_id),'INVALID_FILE_REFERENCE');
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
  allowedOperations(){return ['replace','create'];}
  // Archival eligibility is separate from the operations this tool may execute.
  archiveOperations(){return this.allowedOperations();}
  async validatePreparation(sc,state,old){need(old.parent.dev===state.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');}
  plannedPlacement(old){return {mode:old.meta?.mode??0o644,uid:uid(),gid:old.meta?.gid??old.parent.gid};}
  async erase(sc,rel,expected){
    const {full}=await this.locate(sc,rel);
    need(same((await this.snapshot(sc,rel)).meta,expected),'ROLLBACK_CONFLICT');
    await fs.unlink(full);await syncDir(path.dirname(full));
    need((await this.snapshot(sc,rel)).meta===null,'ROLLBACK_VERIFY_FAILED');
  }
  async planArchive(create=false){
    const root=this.stateDir, archive=path.join(root,'archive-rolled-back');
    if(create)try{await fs.mkdir(archive,{mode:0o700});await syncDir(root);}catch(e){if(e.code!=='EEXIST')throw e;}
    const stat=await ancestors(archive,root);
    need((stat.mode&0o077)===0,'UNSAFE_PLAN_ARCHIVE');
    return archive;
  }
  async archiveCompleted(active){
    const archive=await this.planArchive(true);
    let archived=(await fs.readdir(archive)).filter(n=>UUID.test(n)).length;
    for(const id of active){
      if(active.length<MAX_PLANS||archived>=MAX_ARCHIVED_PLANS)break;
      const dir=path.join(this.stateDir,id);
      // Only immutable rolled-back receipts, not applied, prepared, broken or uncertain plans.
      try{
        const stat=await ancestors(dir,this.stateDir);
        if(stat.mode&0o077)continue;
        const state=await this.getState(dir);
        if(state.status!=='rolled_back'||Object.keys(state).length!==1)continue;
        const raw=await readPrivate(path.join(dir,'plan.json'),64*1024);
        const record=JSON.parse(raw);
        if(record.schema!==1||record.id!==id||!this.archiveOperations().includes(record.operation)||
           !HASH.test(record.subject??'')||!HASH.test(record.target??''))continue;
        domain(record.site);filePath(record.path);
        const op=record.operation;
        if(op==='create'?record.before!==null:!record.before)continue;
        if(op==='delete'||op==='move'?record.after!==null:!record.after)continue;
        if(op==='move'){filePath(record.to);if(record.to===record.path)continue;}
        if(record.before!==null){
          const before=await readPrivate(path.join(dir,'old.bin'));
          if(before.length!==record.before.size||sha(before)!==record.before.sha256)continue;
        }
        if(record.after!==null){
          const after=await readPrivate(path.join(dir,'new.bin'));
          if(after.length!==record.after.size||sha(after)!==record.after.sha256)continue;
        }
      }catch{continue;}
      const destination=path.join(archive,id);
      try{await fs.lstat(destination);continue;}catch(e){if(e.code!=='ENOENT')throw e;}
      await fs.rename(dir,destination);
      await syncDir(archive);await syncDir(this.stateDir);
      active=active.filter(n=>n!==id);archived++;
    }
    return active;
  }
  extraPlanSlots(){return 0;}
  planPartition(){return null;}
  async privatePlanPartition(partition,state,create=false){
    need(/^[a-z][a-z0-9-]{0,60}$/.test(partition.name)&&Number.isInteger(partition.limit)&&
      partition.limit>=1&&partition.limit<=8,'INVALID_PRIVATE_PLAN_PARTITION');
    const dir=path.join(this.stateDir,partition.name);
    if(create)try{await fs.mkdir(dir,{mode:0o700});await syncDir(this.stateDir);}catch(e){if(e.code!=='EEXIST')throw e;}
    const stat=await ancestors(dir,this.stateDir);
    need((stat.mode&0o077)===0&&stat.dev===state.dev,'UNSAFE_PRIVATE_PLAN_PARTITION');
    return dir;
  }
  async reservePlanDirectory(state,extra=0,partition=null){
    need(Number.isInteger(extra)&&extra>=0&&extra<=40,'INVALID_PRIVATE_PLAN_RESERVE');
    // Serializes quota and allocation, not SFTP. Incomplete journals count toward the quota.
    const live=await this.privateState();need(live.ino===state.ino&&live.dev===state.dev,'PRIVATE_STATE_CHANGED');
    const root=partition?await this.privatePlanPartition(partition,live,true):this.stateDir;
    const lock=path.join(root,'plan-allocation.lock');
    try{await fs.mkdir(lock,{mode:0o700});}catch(error){
      if(error.code==='EEXIST')throw new GateError('PLAN_ALLOCATION_BUSY');
      throw error;
    }
    try{
      let active=(await fs.readdir(root)).filter(n=>UUID.test(n));
      if(!partition&&active.length>=MAX_PLANS)active=await this.archiveCompleted(active);
      need(active.length<(partition?.limit??(MAX_PLANS+extra)),partition?'STAGING_COPY_PLAN_STORAGE_LIMIT':'PRIVATE_PLAN_STORAGE_LIMIT');
      const id=randomUUID(),dir=path.join(root,id);
      await fs.mkdir(dir,{mode:0o700});await syncDir(root);
      return {id,dir};
    }finally{await fs.rmdir(lock);await syncDir(root);}
  }
  async prepare(subject,site,rel,operation,data,expected=null,{requireExistingDirectory=false,sourceArchiveSha256=null}={}){
    need(typeof subject==='string'&&subject.length>0&&Buffer.isBuffer(data)&&data.length<=LIMIT&&this.allowedOperations().includes(operation),'INVALID_PLAN_PAYLOAD');
    const sc=await this.scope(site,rel), state=await this.privateState(),old=await this.snapshot(sc,rel);
    await this.validatePreparation(sc,state,old);
    if(requireExistingDirectory)need(operation==='create'&&old.parent&&!old.parent.absent,'STAGING_DIRECTORY_MUST_EXIST');
    if(sourceArchiveSha256!==null)need(requireExistingDirectory&&typeof sourceArchiveSha256==='string'&&HASH.test(sourceArchiveSha256),'INVALID_ZIP_SOURCE_DIGEST');
    if(operation==='replace'||operation==='delete')need(old.data!==null,'REPLACE_REQUIRES_EXISTING_FILE');
    else need(sc.policy.allowCreate&&old.data===null,'CREATE_NOT_ALLOWED_OR_FILE_EXISTS');
    if(expected!==null)need(old.meta?.sha256===expected,'BASELINE_DIGEST_MISMATCH');
    const after=operation==='delete'?null:sha(data);need(operation==='delete'||old.meta?.sha256!==after,'NO_CHANGE');
    const {id,dir}=await this.reservePlanDirectory(state,this.extraPlanSlots(sc,rel,operation,old,data),this.planPartition(site,rel,operation));
    const plan={schema:1,id,subject:sha(subject),site,path:rel,operation,target:sc.identity,before:old.meta,after:operation==='delete'?null:{sha256:after,size:data.length,...this.plannedPlacement(old)},created_at:this.now(),expires_at:this.now()+3600000,...(requireExistingDirectory?{require_existing_directory:true}:{}),...(sourceArchiveSha256?{source_archive_sha256:sourceArchiveSha256}:{})};
    if(after!==null)await writePrivate(path.join(dir,'new.bin'),data);if(old.data!==null)await writePrivate(path.join(dir,'old.bin'),old.data);
    const raw=bytes(plan);await writePrivate(path.join(dir,'plan.json'),raw);await writePrivate(path.join(dir,'state.json'),bytes({status:'prepared'}));await syncDir(dir);await syncDir(this.stateDir);
    if(after!==null)need(sha(await readPrivate(path.join(dir,'new.bin')))===after,'PAYLOAD_VERIFY_FAILED');
    if(old.data!==null)need(sha(await readPrivate(path.join(dir,'old.bin')))===old.meta.sha256,'BACKUP_VERIFY_FAILED');
    return {status:'PLAN_PREPARED_NO_WEBSITE_WRITE',site,path:rel,operation,plan_id:id,approval_sha256:sha(raw),before_sha256:old.meta?.sha256??null,after_sha256:after,size_bytes:data.length,expires_at:plan.expires_at};
  }
  async locatePrivatePlan(id,partition=null,state=null){
    if(partition){
      try{
        const dir=path.join(await this.privatePlanPartition(partition,state),id);
        const d=await ancestors(dir,this.stateDir);
        need((d.mode&0o077)===0&&d.dev===state.dev,'UNSAFE_PLAN_DIRECTORY');
        return dir;
      }catch(e){if(e.code!=='ENOENT')throw e;}
    }
    // Old plans remain recoverable from the original location.
    let dir=path.join(this.stateDir,id),ds,archived=false;
    try{ds=await ancestors(dir,this.stateDir);}catch(e){
      if(e.code!=='ENOENT')throw e;
      dir=path.join(await this.planArchive(),id);
      ds=await ancestors(dir,this.stateDir);archived=true;
    }
    need((ds.mode&0o077)===0,'UNSAFE_PLAN_DIRECTORY');
    if(archived)need((await this.getState(dir)).status==='rolled_back','UNSAFE_ARCHIVED_PLAN');
    return dir;
  }
  async load(subject,args){
    obj(args,['plan_id','approval_sha256','site','path']);need(typeof args.plan_id==='string'&&UUID.test(args.plan_id)&&typeof args.approval_sha256==='string'&&HASH.test(args.approval_sha256),'INVALID_PLAN_ID_OR_APPROVAL');
    const state=await this.privateState();const dir=await this.locatePrivatePlan(args.plan_id,this.planPartition(args.site,args.path),state);
    const raw=await readPrivate(path.join(dir,'plan.json'),64*1024);need(sha(raw)===args.approval_sha256,'EXACT_PLAN_APPROVAL_REQUIRED');
    const plan=JSON.parse(raw);need(plan.schema===1&&plan.id===args.plan_id&&plan.subject===sha(subject)&&plan.site===args.site&&plan.path===args.path&&this.allowedOperations().includes(plan.operation),'PLAN_OWNER_OR_TARGET_MISMATCH');
    const sc=await this.scope(plan.site,plan.path);need(sc.identity===plan.target,'TARGET_CHANGED_AFTER_PLAN');
    let next=null;if(plan.operation!=='delete'){next=await readPrivate(path.join(dir,'new.bin'));need(next.length===plan.after.size&&sha(next)===plan.after.sha256,'PAYLOAD_CHANGED_AFTER_PLAN');}else need(plan.after===null&&plan.before!==null,'INVALID_DELETE_PLAN');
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
  async apply(subject,args){
    const x=await this.load(subject,args);const {plan,sc,dir,next}=x;
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='prepared'&&this.now()<=plan.expires_at,'PLAN_NOT_PREPARED_OR_EXPIRED');
      const live=await this.scope(plan.site,plan.path);need(live.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      const current=await this.snapshot(sc,plan.path);need(same(current.meta,plan.before),'BASELINE_CHANGED_AFTER_PLAN');
      if(plan.require_existing_directory===true)need(plan.operation==='create'&&current.parent&&!current.parent.absent,'STAGING_DIRECTORY_MUST_EXIST');
      await this.setState(dir,{status:'applying'});
      try{const applied=plan.operation==='delete'?(await this.erase(sc,plan.path,plan.before),null):await this.put(sc,plan.path,next,plan.before,plan.after,{requireExistingDirectory:plan.require_existing_directory===true});await this.setState(dir,{status:'applied',applied});return {status:plan.operation==='delete'?'DELETED_BACKUP_RETAINED_VERIFIED':'APPLIED_BYTES_AND_MODE_VERIFIED',site:plan.site,path:plan.path,sha256:applied?.sha256??null,plan_id:plan.id};}
      catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async rollback(subject,args){
    const x=await this.load(subject,args);const {plan,sc,dir,old}=x;
    return this.lock(sc,async preserve=>{
      const state=await this.getState(dir);need(state.status==='applied'&&(state.applied||plan.operation==='delete'&&state.applied===null),'PLAN_NOT_APPLIED');
      const live=await this.scope(plan.site,plan.path);need(live.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
      const current=await this.snapshot(sc,plan.path);need(same(current.meta,state.applied),'ROLLBACK_CONFLICT');
      await this.setState(dir,{status:'rolling_back'});
      try{
        if(old!==null){const restored=await this.put(sc,plan.path,old,state.applied,plan.before);need(restored.sha256===plan.before.sha256,'ROLLBACK_VERIFY_FAILED');}
        else await this.erase(sc,plan.path,state.applied);
        await this.setState(dir,{status:'rolled_back'});return {status:'ROLLED_BACK_VERIFIED',site:plan.site,path:plan.path,plan_id:plan.id};
      }catch{preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');}
    });
  }
  async status(subject,args){const {dir,plan}=await this.load(subject,args);const s=await this.getState(dir);return {site:plan.site,path:plan.path,plan_id:plan.id,status:s.status};}
  async clearCache(site,confirm){need(site===confirm,'CONFIRM_EXACT_SITE');const sc=await this.scope(site);need(sc.policy.allowCache,'CACHE_NOT_AUTHORIZED');return this.provider.clearCache(sc.site);}
}
