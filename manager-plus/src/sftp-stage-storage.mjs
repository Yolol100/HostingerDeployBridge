import posix from 'node:path/posix';
import {randomUUID} from 'node:crypto';
import {ScopedStorage} from './core.mjs';
import {CANARY_SITE} from './sftp-write-canary.mjs';
import {EXTENSION_BASELINE_FILES} from './sftp-read.mjs';
import {GateError,domain,need,obj,sha} from './security.mjs';

const MAX=64*1024;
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
const safeFile=(x,owner,modes=[0o600])=>x?.isFile()&&Number.isSafeInteger(x.uid)&&x.uid===owner&&Number.isSafeInteger(x.gid)&&Number.isSafeInteger(x.size)&&x.size>=0&&x.size<=MAX&&modes.includes(x.mode&0o7777)&&Number.isSafeInteger(x.mtime);
const identity=a=>({mode:a.mode&0o777,uid:a.uid,gid:a.gid,size:a.size,mtime:a.mtime});
async function checkedDirectory(s,root,allowAbsent=false){
 const parent=await rpc(s,'lstat',root);need(parent?.isDirectory()&&await rpc(s,'realpath',root)===root&&Number.isSafeInteger(parent.uid)&&Number.isSafeInteger(parent.gid),'SFTP_STAGE_ROOT_UNVERIFIED');
 const dir=root+'/hmp-file-lifecycle';
 const a=await lstat(s,dir);
 if(a===null&&allowAbsent)return {dir,uid:parent.uid,gid:parent.gid,absent:true};
 need(privateDir(a,parent.uid)&&await rpc(s,'realpath',dir)===dir,'SFTP_STAGE_DIRECTORY_UNVERIFIED');
 return {dir,uid:a.uid,gid:a.gid};
}

async function fileSnapshot(s,full,parent,expectedSize=null,modes=[0o600]){
 const a=await lstat(s,full);if(a===null)return {data:null,meta:null,parent};
 need(safeFile(a,parent.uid,modes)&&await rpc(s,'realpath',full)===full,'SFTP_UNSAFE_TARGET');
 if(expectedSize!==null)need(a.size===expectedSize,'SFTP_BINARY_FIXTURE_BYTES_CHANGED');
 const h=await rpc(s,'open',full,'r');
 try{
  const before=await rpc(s,'fstat',h);need(safeFile(before,parent.uid,modes)&&same(identity(a),identity(before)),'SFTP_FILE_CHANGED');
  const b=Buffer.alloc(a.size);
  for(let at=0;at<b.length;){
   const n=await rpc(s,'read',h,b,at,b.length-at,at);need(Number.isInteger(n)&&n>0&&n<=b.length-at,'SFTP_SHORT_READ');at+=n;
  }
  const after=await rpc(s,'fstat',h), check=await lstat(s,full);
  need(safeFile(after,parent.uid,modes)&&safeFile(check,parent.uid,modes)&&same(identity(a),identity(after))&&same(identity(a),identity(check))&&await rpc(s,'realpath',full)===full,'SFTP_FILE_CHANGED');
  return {data:b,meta:{sha256:sha(b),...identity(a)},parent};
 }finally{await rpc(s,'close',h);}
}
function usableReceipt(meta,data,wanted){
 return meta?.sha256===sha(data)&&meta.size===data.length&&meta.mode===wanted.mode&&meta.uid===wanted.uid&&meta.gid===wanted.gid;
}

export class SftpStageStorage extends ScopedStorage{
 constructor({transport,fixtureOnlySites=new Set(),binaryFixtureSites=new Set(),...options}){
  super(options);this.transport=transport;this.fixtureOnlySites=fixtureOnlySites;
  this.binaryFixtureSites=new Set(binaryFixtureSites);
 }
 target(site,rel){return this.enabled&&this.policies.has(site)&&validFile(rel)&&(!this.fixtureOnlySites.has(site)||rel===NATIVE_QA_FIXTURE);}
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
 async validatePreparation(_sc,_state,old){need(Number.isSafeInteger(old.parent.uid)&&Number.isSafeInteger(old.parent.gid),'SFTP_STAGE_OWNER_UNVERIFIED');}
 plannedPlacement(old){return {mode:0o600,uid:old.parent.uid,gid:old.meta?.gid??old.parent.gid};}
 async locate(sc,rel){
  await this.privateState();
  need(this.target(sc.site.domain,rel),'SFTP_LIFECYCLE_PATH_NOT_ALLOWED');
  return {full:sc.site.root+'/'+rel};
 }
 async prepare(subject,site,rel,operation,data,expected=null){
  need(this.target(site,rel)&&Buffer.isBuffer(data)&&data.length<=MAX,'SFTP_LIFECYCLE_PATH_OR_SIZE');
  return super.prepare(subject,site,rel,operation,data,expected);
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
   return fileSnapshot(s,full,parent);
  });
 }
 async put(sc,rel,data,expected,wanted){
  const {full}=await this.locate(sc,rel);need(data.length<=MAX,'SFTP_FILE_TOO_LARGE');
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const canCreate=expected===null&&this.fixtureOnlySites.has(sc.site.domain)&&rel===NATIVE_QA_FIXTURE;
   let parent=await checkedDirectory(s,root,canCreate);
   if(parent.absent){
    need(parent.uid===wanted.uid&&parent.gid===wanted.gid,'SFTP_STAGE_OWNER_UNVERIFIED');
    await rpc(s,'mkdir',parent.dir,{mode:0o700});
    parent=await checkedDirectory(s,root);
    need(parent.uid===wanted.uid&&parent.gid===wanted.gid,'SFTP_STAGE_OWNER_UNVERIFIED');
   }
   need(same((await fileSnapshot(s,full,parent)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   const tmp=parent.dir+'/.hmp-'+randomUUID();
   const h=await rpc(s,'open',tmp,'wx',{mode:0o600});
   try{
    try{
     for(let i=0;i<data.length;i+=16384)await rpc(s,'write',h,data,i,Math.min(16384,data.length-i),i);
     await rpc(s,'ext_openssh_fsync',h);
    }
    finally{await rpc(s,'close',h);}
    const x=await fileSnapshot(s,tmp,parent);
    need(usableReceipt(x.meta,data,wanted),'SFTP_TEMP_READBACK_FAILED');
    need(same((await fileSnapshot(s,full,parent)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
    // For a missing file, hardlink atomically fails if anybody raced to create it.
    // Existing replacements require an atomic POSIX rename; there is no fallback.
    if(expected===null)await rpc(s,'ext_openssh_hardlink',tmp,full);
    else await rpc(s,'ext_openssh_rename',tmp,full);
    const after=await fileSnapshot(s,full,parent);
    need(usableReceipt(after.meta,data,wanted),'SFTP_REPLACEMENT_VERIFY_FAILED');
    return after.meta;
   }finally{
    const a=await lstat(s,tmp);
    if(a!==null){need(safeFile(a,parent.uid)&&await rpc(s,'realpath',tmp)===tmp,'SFTP_TEMP_CLEANUP_CONFLICT');await rpc(s,'unlink',tmp);}
   }
  });
 }
 async erase(sc,rel,expected){
  const {full}=await this.locate(sc,rel);need(expected!==null,'BASELINE_DIGEST_REQUIRED');
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const parent=await checkedDirectory(s,root);
   need(same((await fileSnapshot(s,full,parent)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   await rpc(s,'unlink',full);
   need(await lstat(s,full)===null,'SFTP_DELETION_NOT_VERIFIED');
  });
 }
}


// Separate staging-only route: the tool accepts no caller-provided file content.
// Reuses the existing durable backup, digest/owner approval and site-release lock.
const COMMENT='HMP stagingproef';
const EXT_MODES=[0o644];
export class ExtensionCommentStorage extends ScopedStorage {
 constructor({transport,...options}){super(options);this.transport=transport;}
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
   return fileSnapshot(s,root+'/'+rel,p,null,EXT_MODES);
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
  need(expected&&wanted?.mode===0o644&&data.length<=MAX,'EXTENSION_COMMENT_REPLACEMENT_NOT_ALLOWED');
  const full=sc.site.root+'/'+rel;
  return this.transport.withStagingSession(sc.site.domain,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   let parent=await this.assertDirectories(s,root,rel);
   need(same((await fileSnapshot(s,full,parent,null,EXT_MODES)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
   const tmp=parent.dir+'/.hmp-extension-'+randomUUID();
   const h=await rpc(s,'open',tmp,'wx',{mode:0o600});
   try{
    try{
     for(let i=0;i<data.length;i+=16384)await rpc(s,'write',h,data,i,Math.min(16384,data.length-i),i);
     await rpc(s,'fsetstat',h,{mode:wanted.mode});
     await rpc(s,'ext_openssh_fsync',h);
    }finally{await rpc(s,'close',h);}
    need(usableReceipt((await fileSnapshot(s,tmp,parent,null,EXT_MODES)).meta,data,wanted),'SFTP_TEMP_READBACK_FAILED');
    parent=await this.assertDirectories(s,root,rel);
    need(same((await fileSnapshot(s,full,parent,null,EXT_MODES)).meta,expected),'BASELINE_CHANGED_AFTER_PLAN');
    await rpc(s,'ext_openssh_rename',tmp,full);
    const check=await fileSnapshot(s,full,parent,null,EXT_MODES);
    need(usableReceipt(check.meta,data,wanted),'SFTP_REPLACEMENT_VERIFY_FAILED');
    return check.meta;
   }finally{
    const current=await lstat(s,tmp);
    if(current!==null){need(safeFile(current,parent.uid,[0o600,0o644])&&await rpc(s,'realpath',tmp)===tmp,'SFTP_TEMP_CLEANUP_CONFLICT');await rpc(s,'unlink',tmp);}
   }
  });
 }
}
