import posix from 'node:path/posix';
import {randomUUID} from 'node:crypto';
import {ScopedStorage,syncDir,writePrivate,readPrivate} from './core.mjs';
import {CANARY_SITE} from './sftp-write-canary.mjs';
import {EXTENSION_BASELINE_FILES} from './sftp-read.mjs';
import {GateError,domain,need,obj,sha} from './security.mjs';

const MAX=64*1024;
export const VROOM_COPY_SITE='test.vroomrijscholen.nl';
export const VROOM_COPY_PATH='hmp-file-lifecycle/vroom-style-copy.css';
export const CONFIGURED_THEME_COPY_PATH='hmp-file-lifecycle/hmp-theme-copy.css';
const VROOM_COPY_LIMIT=96*1024;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export const NATIVE_QA_FIXTURE='hmp-file-lifecycle/probe.css';
export const BINARY_QA_FIXTURE='hmp-file-lifecycle/probe.png';
export const BINARY_QA_SHA256='206836e72fd44a33398ee4f75588c3d58f0c190f05a4f1335f436cfa8f134ae2';
const validFile=p=>typeof p==='string'&&/^hmp-file-lifecycle\/[a-z0-9][a-z0-9_-]{0,60}\.(txt|css)$/.test(p);

function rpc(s,method,...args){
 return new Promise((resolve,reject)=>{
  need(typeof s[method]==='function','SFTP_SERVER_CAPABILITY_UNAVAILABLE');
  s[method](...args,(e,...r)=>e?reject(e):resolve(r[0]));
 });
}
async function lstat(s,p){try{return await rpc(s,'lstat',p);}catch(e){if(e?.code===2)return null;throw e;}}
const privateDir=(x,owner)=>x?.isDirectory()&&Number.isSafeInteger(x.uid)&&x.uid===owner&&(x.mode&0o777)===0o700;
const safeFile=(x,owner,modes=[0o600],limit=MAX)=>x?.isFile()&&Number.isSafeInteger(x.uid)&&x.uid===owner&&Number.isSafeInteger(x.gid)&&Number.isSafeInteger(x.size)&&x.size>=0&&x.size<=limit&&modes.includes(x.mode&0o7777)&&Number.isSafeInteger(x.mtime);
const identity=a=>({mode:a.mode&0o777,uid:a.uid,gid:a.gid,size:a.size,mtime:a.mtime});
async function checkedDirectory(s,root,allowAbsent=false){
 const parent=await rpc(s,'lstat',root);need(parent?.isDirectory()&&await rpc(s,'realpath',root)===root&&Number.isSafeInteger(parent.uid)&&Number.isSafeInteger(parent.gid),'SFTP_STAGE_ROOT_UNVERIFIED');
 const dir=root+'/hmp-file-lifecycle';
 const a=await lstat(s,dir);
 if(a===null&&allowAbsent)return {dir,uid:parent.uid,gid:parent.gid,absent:true};
 need(privateDir(a,parent.uid)&&await rpc(s,'realpath',dir)===dir,'SFTP_STAGE_DIRECTORY_UNVERIFIED');
 return {dir,uid:a.uid,gid:a.gid};
}

async function fileSnapshot(s,full,parent,expectedSize=null,modes=[0o600],limit=MAX){
 const a=await lstat(s,full);if(a===null)return {data:null,meta:null,parent};
 need(safeFile(a,parent.uid,modes,limit)&&await rpc(s,'realpath',full)===full,'SFTP_UNSAFE_TARGET');
 if(expectedSize!==null)need(a.size===expectedSize,'SFTP_BINARY_FIXTURE_BYTES_CHANGED');
 const h=await rpc(s,'open',full,'r');
 try{
  const before=await rpc(s,'fstat',h);need(safeFile(before,parent.uid,modes,limit)&&same(identity(a),identity(before)),'SFTP_FILE_CHANGED');
  const b=Buffer.alloc(a.size);
  for(let at=0;at<b.length;){
   const n=await rpc(s,'read',h,b,at,b.length-at,at);need(Number.isInteger(n)&&n>0&&n<=b.length-at,'SFTP_SHORT_READ');at+=n;
  }
  const after=await rpc(s,'fstat',h), check=await lstat(s,full);
  need(safeFile(after,parent.uid,modes,limit)&&safeFile(check,parent.uid,modes,limit)&&same(identity(a),identity(after))&&same(identity(a),identity(check))&&await rpc(s,'realpath',full)===full,'SFTP_FILE_CHANGED');
  return {data:b,meta:{sha256:sha(b),...identity(a)},parent};
 }finally{await rpc(s,'close',h);}
}
function usableReceipt(meta,data,wanted){
 return meta?.sha256===sha(data)&&meta.size===data.length&&meta.mode===wanted.mode&&meta.uid===wanted.uid&&meta.gid===wanted.gid;
}

// All three SFTP adapters share one private journal and quota. They can move
// verified terminal receipts to its archive, but cannot execute one another's plans.
class SftpJournalStorage extends ScopedStorage {
 archiveOperations(){return ['create','replace','delete','move'];}
}
export class SftpStageStorage extends SftpJournalStorage{
 constructor({transport,fixtureOnlySites=new Set(),binaryFixtureSites=new Set(),vroomCopyEnabled=false,configuredThemeCopySites=new Set(),...options}){
  super(options);this.transport=transport;this.fixtureOnlySites=fixtureOnlySites;
  this.binaryFixtureSites=new Set(binaryFixtureSites);
  this.vroomCopyEnabled=vroomCopyEnabled===true;
  this.configuredThemeCopySites=new Set(configuredThemeCopySites);
 }
 isVroomCopy(site,rel){return this.vroomCopyEnabled&&site===VROOM_COPY_SITE&&rel===VROOM_COPY_PATH&&this.fixtureOnlySites.has(site);}
 isConfiguredThemeCopy(site,rel){return rel===CONFIGURED_THEME_COPY_PATH&&this.configuredThemeCopySites.has(site)&&this.fixtureOnlySites.has(site);}
 isThemeCopy(site,rel){return this.isVroomCopy(site,rel)||this.isConfiguredThemeCopy(site,rel);}
 byteLimit(site,rel){return this.isThemeCopy(site,rel)?VROOM_COPY_LIMIT:MAX;}
 // The exact inactive stylesheet has six private plan slots, two reserved for cleanup.
 // It never borrows or archives shared plans, even if the shared journal is full.
 planPartition(site,rel,operation){
  if(!this.isThemeCopy(site,rel))return null;
  const name=this.isVroomCopy(site,rel)?'vroom-staging-copy-plans':'theme-copy-'+sha(Buffer.from(site)).slice(0,32);
  return {name,limit:operation==='delete'?6:4};
 }
 target(site,rel){return this.enabled&&this.policies.has(site)&&validFile(rel)&&
   (rel===CONFIGURED_THEME_COPY_PATH?this.isConfiguredThemeCopy(site,rel):!this.fixtureOnlySites.has(site)||rel===NATIVE_QA_FIXTURE||this.isVroomCopy(site,rel));}
 // Internal read-only canary; intentionally not reachable through MCP, a URL,
 // text read actions or write plans. The fixture digest is not caller-supplied.
 async readBinaryFixture(site,rel){
  need(this.enabled&&this.binaryFixtureSites.has(site)&&this.fixtureOnlySites.has(site)&&rel===BINARY_QA_FIXTURE,'SFTP_BINARY_FIXTURE_NOT_ALLOWED');
  const sc=await this.scope(site,rel);
  return this.transport.withStagingSession(site,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const parent=await checkedDirectory(s,root,true);
   need(!parent.absent,'SFTP_BINARY_FIXTURE_MISSING');
   const snap=await fileSnapshot(s,root+'/'+BINARY_QA_FIXTURE,parent,72);
   need(snap.data!==null,'SFTP_BINARY_FIXTURE_MISSING');
   need(snap.data.length===72&&snap.meta.sha256===BINARY_QA_SHA256,'SFTP_BINARY_FIXTURE_BYTES_CHANGED');
   return {data:snap.data,receipt:{status:'STAGING_BINARY_FIXTURE_VERIFIED',mime_type:'image/png',filename:'probe.png',size_bytes:72,sha256:BINARY_QA_SHA256,website_changed:false}};
  });
 }
 allowedOperations(){return ['replace','create','delete'];}
 // Only the already configured isolated CSS fixture can use this tiny quota.
 // Cleanup gets an additional reserve so a partial QA run can be unwound.
 extraPlanSlots(sc,rel,operation,old,data){
  if(rel!==NATIVE_QA_FIXTURE||!this.fixtureOnlySites.has(sc.site.domain)||!this.target(sc.site.domain,rel)||
     (old.data?.length??0)>1024||data.length>1024)return 0;
  return operation==='delete'?40:32;
 }
 async validatePreparation(_sc,_state,old){need(Number.isSafeInteger(old.parent.uid)&&Number.isSafeInteger(old.parent.gid),'SFTP_STAGE_OWNER_UNVERIFIED');}
 plannedPlacement(old){return {mode:0o600,uid:old.parent.uid,gid:old.meta?.gid??old.parent.gid};}
 async locate(sc,rel){
  await this.privateState();
  need(this.target(sc.site.domain,rel),'SFTP_LIFECYCLE_PATH_NOT_ALLOWED');
  return {full:sc.site.root+'/'+rel};
 }
 async readText(site,rel){
  if(!this.isThemeCopy(site,rel))return super.readText(site,rel);
  const sc=await this.scope(site,rel),snap=await this.snapshot(sc,rel);
  need(snap.data!==null,'FILE_MISSING_OR_TOO_LARGE');
  const content=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(snap.data);
  need(Buffer.from(content).equals(snap.data),'NOT_EXACT_UTF8');
  return {site,path:rel,sha256:snap.meta.sha256,size_bytes:snap.meta.size,content,exact_bytes_verified:true};
 }
 async prepare(subject,site,rel,operation,data,expected=null,options){
  need(this.target(site,rel)&&Buffer.isBuffer(data)&&data.length<=this.byteLimit(site,rel),'SFTP_LIFECYCLE_PATH_OR_SIZE');
  return super.prepare(subject,site,rel,operation,data,expected,options);
 }
 async prepareDelete(subject,args){
  obj(args,['site','path','expected_sha256']);
  need(typeof args.expected_sha256==='string'&&/^[a-f0-9]{64}$/.test(args.expected_sha256),'BASELINE_DIGEST_REQUIRED');
  return this.prepare(subject,args.site,args.path,'delete',Buffer.alloc(0),args.expected_sha256);
 }
 async snapshot(sc,rel){
  const {full}=await this.locate(sc,rel);
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const allowMissing=this.fixtureOnlySites.has(sc.site.domain)&&rel===NATIVE_QA_FIXTURE;
   const parent=await checkedDirectory(s,root,allowMissing);
   if(parent.absent)return {data:null,meta:null,parent};
   return fileSnapshot(s,full,parent,null,[0o600],this.byteLimit(sc.site.domain,rel));
  });
 }
 async put(sc,rel,data,expected,wanted,{requireExistingDirectory=false}={}){
  const {full}=await this.locate(sc,rel);need(data.length<=this.byteLimit(sc.site.domain,rel),'SFTP_FILE_TOO_LARGE');
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const canCreate=!requireExistingDirectory&&expected===null&&this.fixtureOnlySites.has(sc.site.domain)&&rel===NATIVE_QA_FIXTURE;
   let parent=await checkedDirectory(s,root,canCreate);
   if(parent.absent){
    need(parent.uid===wanted.uid&&parent.gid===wanted.gid,'SFTP_STAGE_OWNER_UNVERIFIED');
    await rpc(s,'mkdir',parent.dir,{mode:0o700});
    parent=await checkedDirectory(s,root);
    need(parent.uid===wanted.uid&&parent.gid===wanted.gid,'SFTP_STAGE_OWNER_UNVERIFIED');
   }
   need(same((await fileSnapshot(s,full,parent,null,[0o600],this.byteLimit(sc.site.domain,rel))).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   const tmp=parent.dir+'/.hmp-'+randomUUID();
   const h=await rpc(s,'open',tmp,'wx',{mode:0o600});
   try{
    try{
     for(let i=0;i<data.length;i+=16384)await rpc(s,'write',h,data,i,Math.min(16384,data.length-i),i);
     await rpc(s,'ext_openssh_fsync',h);
    }
    finally{await rpc(s,'close',h);}
    const x=await fileSnapshot(s,tmp,parent,null,[0o600],this.byteLimit(sc.site.domain,rel));
    need(usableReceipt(x.meta,data,wanted),'SFTP_TEMP_READBACK_FAILED');
    need(same((await fileSnapshot(s,full,parent,null,[0o600],this.byteLimit(sc.site.domain,rel))).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
    // For a missing file, hardlink atomically fails if anybody raced to create it.
    // Existing replacements require an atomic POSIX rename; there is no fallback.
    if(expected===null)await rpc(s,'ext_openssh_hardlink',tmp,full);
    else await rpc(s,'ext_openssh_rename',tmp,full);
    const after=await fileSnapshot(s,full,parent,null,[0o600],this.byteLimit(sc.site.domain,rel));
    need(usableReceipt(after.meta,data,wanted),'SFTP_REPLACEMENT_VERIFY_FAILED');
    return after.meta;
   }finally{
    const a=await lstat(s,tmp);
    if(a!==null){need(safeFile(a,parent.uid,[0o600],this.byteLimit(sc.site.domain,rel))&&await rpc(s,'realpath',tmp)===tmp,'SFTP_TEMP_CLEANUP_CONFLICT');await rpc(s,'unlink',tmp);}
   }
  });
 }
 async erase(sc,rel,expected){
  const {full}=await this.locate(sc,rel);need(expected!==null,'BASELINE_DIGEST_REQUIRED');
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const parent=await checkedDirectory(s,root);
   need(same((await fileSnapshot(s,full,parent,null,[0o600],this.byteLimit(sc.site.domain,rel))).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   await rpc(s,'unlink',full);
   need(await lstat(s,full)===null,'SFTP_DELETION_NOT_VERIFIED');
  });
 }
}


// Separate staging-only route: the tool accepts no caller-provided file content.
// Reuses the existing durable backup, digest/owner approval and site-release lock.
const COMMENT='HMP stagingproef';
const EXT_MODES=[0o644];
export class ExtensionCommentStorage extends SftpJournalStorage {
 constructor({transport,...options}){super(options);this.transport=transport;}
 byteLimit(){return MAX;}
 allowedOperations(){return ['replace'];}
 async validatePreparation(_sc,_state,old){need(old.meta?.mode===0o644&&old.meta.uid===old.parent.uid,'EXTENSION_COMMENT_FILE_METADATA_UNVERIFIED');}
 plannedPlacement(old){return {mode:old.meta.mode,uid:old.meta.uid,gid:old.meta.gid};}
 async scope(site,rel){
  need(this.enabled&&site===CANARY_SITE&&typeof rel==='string'&&Object.hasOwn(EXTENSION_BASELINE_FILES,rel),'EXTENSION_COMMENT_PATH_NOT_ALLOWED');
  const sc=await super.scope(site,rel);
  need(sc.site.parent==='concept-webactueel-4.com'&&sc.site.relativeRoot==='test'&&sc.site.type==='wordpress','CANARY_STAGING_ONLY');
  return sc;
 }
 async assertDirectories(s,root,rel){
  const parent=await checkedDirectory(s,root);
  let cursor=root;
  for(const segment of rel.split('/').slice(0,-1)){
   cursor+='/'+segment;
   const a=await lstat(s,cursor);
   need(a?.isDirectory()&&a.uid===parent.uid&&(a.mode&0o7022)===0&&await rpc(s,'realpath',cursor)===cursor,'EXTENSION_COMMENT_DIRECTORY_UNVERIFIED');
  }
  return parent;
 }
 async snapshot(sc,rel){
  await this.privateState();
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const p=await this.assertDirectories(s,root,rel);
   return fileSnapshot(s,root+'/'+rel,p,null,EXT_MODES,this.byteLimit());
  });
 }
 async prepareComment(subject,args){
  obj(args,['site','path','expected_sha256']);need(/^[a-f0-9]{64}$/.test(args.expected_sha256??''),'BASELINE_DIGEST_REQUIRED');
  const sc=await this.scope(args.site,args.path);
  await this.provider.checkInactiveExtension(sc.site,EXTENSION_BASELINE_FILES[args.path]);
  const old=await this.snapshot(sc,args.path);
  need(old.data&&old.meta.sha256===args.expected_sha256&&!old.data.includes(COMMENT),'BASELINE_DIGEST_MISMATCH');
  const line=EXTENSION_BASELINE_FILES[args.path]==='theme_css'?'/* '+COMMENT+' */':COMMENT;
  const suffix=Buffer.from((old.data.at(-1)===10?'':'\n')+line+'\n');
  const candidate=Buffer.concat([old.data,suffix]);
  need(candidate.length<=MAX,'SFTP_FILE_TOO_LARGE');
  const plan=await this.prepare(subject,args.site,args.path,'replace',candidate,args.expected_sha256);
  return {...plan,approved_addition:line,original_mode:'0644',rollback_required:true};
 }
 async applyComment(subject,args){
  const {sc}=await this.load(subject,args);
  await this.provider.checkInactiveExtension(sc.site,EXTENSION_BASELINE_FILES[args.path]);
  return this.apply(subject,args);
 }
 async restoreComment(subject,args){
  const x=await this.load(subject,args);
  const rolled=await this.rollback(subject,args);
  const original=await this.snapshot(x.sc,args.path);
  need(rolled.status==='ROLLED_BACK_VERIFIED'&&usableReceipt(original.meta,x.old,x.plan.before),'ROLLBACK_VERIFY_FAILED');
  return {status:'STAGING_EXTENSION_COMMENT_RESTORED',site:args.site,path:args.path,
   before_sha256:x.plan.before.sha256,temporary_sha256:x.plan.after.sha256,restored_sha256:original.meta.sha256,
   original_mode:'0644',restored_mode:'0644',owner_and_group_preserved:true,permanent_website_change:false};
 }
 async put(sc,rel,data,expected,wanted){
  need(expected&&wanted?.mode===0o644&&data.length<=this.byteLimit(),'EXTENSION_COMMENT_REPLACEMENT_NOT_ALLOWED');
  const full=sc.site.root+'/'+rel;
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   let parent=await this.assertDirectories(s,root,rel);
   need(same((await fileSnapshot(s,full,parent,null,EXT_MODES,this.byteLimit())).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   const tmp=parent.dir+'/.hmp-extension-'+randomUUID();
   const h=await rpc(s,'open',tmp,'wx',{mode:0o600});
   try{
    try{
     for(let i=0;i<data.length;i+=16384)await rpc(s,'write',h,data,i,Math.min(16384,data.length-i),i);
     await rpc(s,'fsetstat',h,{mode:wanted.mode});
     await rpc(s,'ext_openssh_fsync',h);
    }finally{await rpc(s,'close',h);}
    need(usableReceipt((await fileSnapshot(s,tmp,parent,null,EXT_MODES,this.byteLimit())).meta,data,wanted),'SFTP_TEMP_READBACK_FAILED');
    parent=await this.assertDirectories(s,root,rel);
    need(same((await fileSnapshot(s,full,parent,null,EXT_MODES,this.byteLimit())).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
    await rpc(s,'ext_openssh_rename',tmp,full);
    const check=await fileSnapshot(s,full,parent,null,EXT_MODES,this.byteLimit());
    need(usableReceipt(check.meta,data,wanted),'SFTP_REPLACEMENT_VERIFY_FAILED');
    return check.meta;
   }finally{
    const current=await lstat(s,tmp);
    if(current!==null){need(safeFile(current,parent.uid,[0o600,0o644],this.byteLimit())&&await rpc(s,'realpath',tmp)===tmp,'SFTP_TEMP_CLEANUP_CONFLICT');await rpc(s,'unlink',tmp);}
   }
  });
 }
}


// This one-file proof is configured privately and uses a fixed inert comment.
// Every read, write, private backup and rollback shares the same site/path gate.
const EXACT_THEME_CSS_LIMIT=96*1024, CSS_SEGMENT=8*1024;
const HASH=/^[a-f0-9]{64}$/;
export class ExactStagingThemeCssStorage extends ExtensionCommentStorage {
 constructor({pin,...opts}){
  super(opts);
  const relativeRoot=pin?.relativeRoot??'test';
  need(pin&&typeof pin.site==='string'&&domain(pin.site)===pin.site&&domain(pin.parent)===pin.parent&&
   (pin.relativeRoot===undefined?pin.site==='test.'+pin.parent:pin.site!==pin.parent&&pin.site.endsWith('.'+pin.parent))&&
   /^[a-z0-9][a-z0-9_-]{0,62}$/.test(relativeRoot)&&
   /^wp-content\/themes\/[a-z0-9][a-z0-9-]{0,62}\/style\.css$/.test(pin.path)&&
   /^u[0-9]{1,20}$/.test(pin.account)&&Number.isSafeInteger(pin.order)&&
   pin.root==='/home/'+pin.account+'/domains/'+pin.parent+'/public_html/'+relativeRoot,'EXACT_THEME_CSS_CONFIG');
  this.pin=Object.freeze({...pin,relativeRoot});
 }
 byteLimit(){return EXACT_THEME_CSS_LIMIT;}
 async scope(site,rel){
  const p=this.pin;
  need(this.enabled&&site===p.site&&rel===p.path,'EXACT_THEME_CSS_SCOPE');
  const sc=await superScopedCss(this,site,rel);
  const r=sc.site;
  need(r.domain===p.site&&r.parent===p.parent&&r.account===p.account&&r.order===p.order&&
   r.root===p.root&&r.relativeRoot===p.relativeRoot&&r.type==='wordpress','EXACT_THEME_CSS_SCOPE');
  return sc;
 }
 exactUtf8(data){
  need(data&&data.length<=this.byteLimit(),'FILE_MISSING_OR_TOO_LARGE');
  let t;try{t=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data);}catch{}
  need(typeof t==='string'&&Buffer.from(t).equals(data)&&!t.includes('\0'),'NOT_EXACT_UTF8');
  return t;
 }
 async readVerifiedSource(site,path,expected){
  need(typeof expected==='string'&&HASH.test(expected),'BASELINE_DIGEST_REQUIRED');
  const sc=await this.scope(site,path),snap=await this.snapshot(sc,path);
  this.exactUtf8(snap.data);
  need(snap.meta.sha256===expected,'BASELINE_DIGEST_MISMATCH');
  return snap.data;
 }
 async readSegment(args){
  obj(args,['site','path','offset'],['expected_sha256']);
  need(Number.isSafeInteger(args.offset)&&args.offset>=0&&
   (args.offset===0&&args.expected_sha256===undefined||HASH.test(args.expected_sha256??'')),'EXACT_THEME_CSS_SEGMENT');
  const sc=await this.scope(args.site,args.path),snap=await this.snapshot(sc,args.path);
  this.exactUtf8(snap.data);
  const {data,meta}=snap, start=args.offset;
  need(args.expected_sha256===undefined||args.expected_sha256===meta.sha256,'BASELINE_DIGEST_MISMATCH');
  const continuation=i=>i<data.length&&(data[i]&0xc0)===0x80;
  need(start<data.length&&!continuation(start),'EXACT_THEME_CSS_SEGMENT');
  let end=Math.min(start+CSS_SEGMENT,data.length);
  while(continuation(end))end--;
  const chunk=data.subarray(start,end);
  return {site:args.site,path:args.path,size_bytes:data.length,sha256:meta.sha256,offset:start,
   chunk_sha256:sha(chunk),chunk_size_bytes:chunk.length,next_offset:end<data.length?end:null,
   content:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(chunk),exact_bytes_verified:true,website_changed:false};
 }

}
// Skip only the older Concept 4-specific binding, not ScopedStorage validation.
const superScopedCss=(storage,site,rel)=>SftpJournalStorage.prototype.scope.call(storage,site,rel);

// General file names, but only bounded text/CSS in an explicitly approved private staging
// fixture tree. Both paths must already have a trusted parent. No mkdir or overwrite.
const movePath=v=>typeof v==='string'&&/^hmp-file-lifecycle\/(?:move-[a-z0-9][a-z0-9_-]{0,30}\/)?[a-z0-9][a-z0-9_-]{0,60}\.(txt|css)$/.test(v);
const moveId=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const moveHash=/^[a-f0-9]{64}$/;
export class StagingMoveStorage extends SftpJournalStorage {
 constructor({transport,...options}){super(options);this.transport=transport;}
 allowedOperations(){return ['move'];}
 async pair(site,from,to){
  need(this.enabled&&this.policies.has(site)&&movePath(from)&&movePath(to)&&from!==to&&posix.extname(from)===posix.extname(to),'MOVE_PLAN_PATH_NOT_AUTHORIZED');
  const sc=await this.scope(site,from);
  need(sc.site.type==='wordpress'&&sc.site.domain===site&&sc.site.parent!==site,'STAGING_MOVE_SITE_NOT_AUTHORIZED');
  if(site===CANARY_SITE)need(sc.site.relativeRoot==='test'&&sc.site.parent==='concept-webactueel-4.com','CANARY_STAGING_ONLY');
  const dest=await this.scope(site,to);
  need(dest.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
  return sc;
 }
 async verifyMoveDirectory(s,root,rel,p){
  const sub=rel.split('/').at(-2);
  if(sub==='hmp-file-lifecycle')return p;
  const dir=root+'/hmp-file-lifecycle/'+sub,a=await lstat(s,dir);
  need(privateDir(a,p.uid)&&(a.mode&0o7777)===0o700&&await rpc(s,'realpath',dir)===dir,'MOVE_PLAN_DIRECTORY_NOT_PRIVATE');
  return {...p,dir};
 }
 async runPair(sc,from,to,visit){
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const p=await checkedDirectory(s,root);
   const pa=await lstat(s,p.dir);need(privateDir(pa,p.uid)&&(pa.mode&0o7777)===0o700&&await rpc(s,'realpath',p.dir)===p.dir,'MOVE_PLAN_DIRECTORY_NOT_PRIVATE');
   const f=root+'/'+from,d=root+'/'+to;
   const check=async()=>{
    const parentFrom=await this.verifyMoveDirectory(s,root,from,p),parentTo=await this.verifyMoveDirectory(s,root,to,p);
    return {from:await fileSnapshot(s,f,parentFrom),to:await fileSnapshot(s,d,parentTo)};
   };
   return visit({s,f,d,check});
  });
 }
 async prepareMove(subject,args){
  obj(args,['site','from_path','to_path','expected_sha256']);
  need(typeof subject==='string'&&subject.length>0&&typeof args.expected_sha256==='string'&&moveHash.test(args.expected_sha256),'BASELINE_DIGEST_REQUIRED');
  const {site,from_path:from,to_path:to,expected_sha256:expected}=args;
  const sc=await this.pair(site,from,to),state=await this.privateState();
  const before=await this.runPair(sc,from,to,async({check})=>{
   const v=await check();
   need(v.from.meta?.sha256===expected&&v.to.meta===null,'MOVE_PLAN_BASELINE_OR_DESTINATION_CHANGED');
   try{new TextDecoder('utf-8',{fatal:true}).decode(v.from.data);}catch{throw new GateError('MOVE_PLAN_UTF8_REQUIRED');}
   return v.from;
  });
  const {id,dir}=await this.reservePlanDirectory(state);
  const plan={schema:1,id,subject:sha(subject),site,path:from,to,operation:'move',target:sc.identity,before:before.meta,after:null,expires_at:this.now()+3600000};
  const raw=Buffer.from(JSON.stringify(plan));
  await writePrivate(posix.join(dir,'old.bin'),before.data);
  await writePrivate(posix.join(dir,'plan.json'),raw);
  await writePrivate(posix.join(dir,'state.json'),Buffer.from('{"status":"prepared"}'));
  await syncDir(dir);await syncDir(this.stateDir);
  need(sha(await readPrivate(posix.join(dir,'old.bin'),MAX))===expected,'BACKUP_VERIFY_FAILED');
  return {status:'MOVE_PLAN_PREPARED_NO_WEBSITE_WRITE',site,from_path:from,to_path:to,sha256:expected,plan_id:id,approval_sha256:sha(raw),expires_at:plan.expires_at};
 }
 async loadMove(subject,args){
  obj(args,['site','from_path','to_path','plan_id','approval_sha256']);
  need(typeof subject==='string'&&subject.length>0&&typeof args.plan_id==='string'&&moveId.test(args.plan_id)&&typeof args.approval_sha256==='string'&&moveHash.test(args.approval_sha256),'INVALID_PLAN_ID_OR_APPROVAL');
  const sc=await this.pair(args.site,args.from_path,args.to_path);await this.privateState();
  const dir=await this.locatePrivatePlan(args.plan_id);
  const raw=await readPrivate(posix.join(dir,'plan.json'),64*1024);
  need(sha(raw)===args.approval_sha256,'EXACT_PLAN_APPROVAL_REQUIRED');const p=JSON.parse(raw);
  need(p.schema===1&&p.id===args.plan_id&&p.operation==='move'&&p.subject===sha(subject)&&p.site===args.site&&p.path===args.from_path&&p.to===args.to_path&&p.target===sc.identity,'PLAN_OWNER_OR_TARGET_MISMATCH');
  const original=await readPrivate(posix.join(dir,'old.bin'),MAX);
  need(sha(original)===p.before.sha256&&original.length===p.before.size,'BACKUP_CORRUPT');
  return {p,sc,dir};
 }
 async turnMove(subject,args,undo){
  const {p,sc,dir}=await this.loadMove(subject,args);
  return this.lock(sc,async preserve=>{
   const s=await this.getState(dir);
   need(undo?s.status==='applied':s.status==='prepared'&&this.now()<=p.expires_at,'MOVE_PLAN_INVALID_STATE');
   const from=undo?p.to:p.path,to=undo?p.path:p.to;
   let started=false;
   try{
    return await this.runPair(sc,from,to,async({s,f,d,check})=>{
     const before=await check();
     need(same(before.from.meta,p.before)&&before.to.meta===null,'MOVE_PLAN_BASELINE_OR_DESTINATION_CHANGED');
     started=true;
     await this.setState(dir,{status:undo?'rolling_back':'applying'});
     // Standard SFTP v3 non-overwriting RENAME. No POSIX extension fallback.
     await rpc(s,'rename',f,d);
     const after=await check();
     need(after.from.meta===null&&same(after.to.meta,p.before),'MOVE_PLAN_READBACK_FAILED');
     await this.setState(dir,{status:undo?'rolled_back':'applied'});
     return {status:undo?'STAGING_MOVE_RESTORED':'STAGING_MOVE_VERIFIED',site:p.site,from_path:from,to_path:to,sha256:after.to.meta.sha256,destination_overwritten:false};
    });
   }catch(e){
    if(!started)throw e;
    preserve();await this.setState(dir,{status:'recovery_required'}).catch(()=>{});throw new GateError('RECOVERY_REQUIRED_DO_NOT_RETRY');
   }
  });
 }
}
