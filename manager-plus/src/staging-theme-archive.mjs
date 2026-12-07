import {createHash} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {pipeline} from 'node:stream/promises';
import {Transform} from 'node:stream';
import yauzl from 'yauzl';
import {need} from './security.mjs';

export const THEME_TOOL='verify_staging_theme_archive';
export const validThemeSlug=slug=>typeof slug==='string'&&/^[a-z0-9][a-z0-9-]{0,62}$/.test(slug);
const MAX_BYTES=768*1024*1024, MAX_SINGLE=256*1024*1024, MAX_ENTRIES=12000;
const hash=()=>createHash('sha256');
const run=promisify(execFile);
const call=(s,fn,...args)=>new Promise((ok,fail)=>s[fn](...args,(e,...v)=>e?fail(e):ok(v)));
const one=async (...a)=>(await call(...a))[0];
const safe=name=>typeof name==='string'&&name.length>0&&Buffer.byteLength(name)<=180&&
 name!=='.'&&name!=='..'&&!/[\\/:\x00-\x1f\x7f]/u.test(name)&&name===name.normalize('NFC')&&!/[. ]$/.test(name);
const same=(x,y)=>x.uid===y.uid&&x.gid===y.gid&&x.mode===y.mode&&x.size===y.size&&
 (x.ino===undefined?x.mtime===y.mtime:x.dev===y.dev&&x.ino===y.ino&&x.mtimeMs===y.mtimeMs&&x.ctimeMs===y.ctimeMs&&x.nlink===y.nlink);
const keyOf=n=>n.toLowerCase();
const stop=(signal)=>signal?.throwIfAborted();

export async function snapshotTheme(sftp,root,out,slug,signal) {
 need(validThemeSlug(slug),'THEME_SCOPE_INVALID');
 let base=root;
 const rootStat=await one(sftp,'lstat',root);
 need(rootStat.isDirectory()&&Number.isSafeInteger(rootStat.uid)&&await one(sftp,'realpath',root)===root,'THEME_ROOT_INVALID');
 for(const part of ('wp-content/themes/'+slug).split('/')){
  base+='/'+part;
  const st=await one(sftp,'lstat',base);
  need(st.isDirectory()&&st.uid===rootStat.uid&&await one(sftp,'realpath',base)===base,'THEME_ROOT_INVALID');
 }
 const files=new Map(), dirs=new Set([slug+'/']), seen=new Set();
 let total=0, count=0;
 await fs.mkdir(out,{mode:0o700});
 const walk=async (remote,local,relative,depth)=>{
  stop(signal);need(depth<=32,'THEME_DEPTH_LIMIT');
  const list=await one(sftp,'readdir',remote);
  need(Array.isArray(list)&&list.length<=MAX_ENTRIES&&count+list.length<=MAX_ENTRIES,'THEME_ENTRY_LIMIT');
  count+=list.length;
  for(const {filename:n} of list){
   stop(signal);
   need(safe(n),'THEME_UNSAFE_ENTRY');
   const child=remote+'/'+n, dst=path.join(local,n), rel=relative+'/'+n, key=keyOf(rel);
   need(!seen.has(key),'THEME_DUPLICATE_ENTRY');seen.add(key);
   const attrs=await one(sftp,'lstat',child);
   need((attrs.isDirectory()||attrs.isFile())&&attrs.uid===rootStat.uid&&!(attrs.mode&0o7000)&&await one(sftp,'realpath',child)===child,'THEME_UNSAFE_ENTRY');
   if(attrs.isDirectory()){
    dirs.add(rel+'/');await fs.mkdir(dst,{mode:0o700});await walk(child,dst,rel,depth+1);
    need(same(attrs,await one(sftp,'lstat',child)),'THEME_SOURCE_CHANGED');continue;
   }
   need(Number.isSafeInteger(attrs.size)&&attrs.size>=0&&attrs.size<=MAX_SINGLE&&total+attrs.size<=MAX_BYTES,'THEME_SIZE_LIMIT');
   total+=attrs.size;
   const f=await one(sftp,'open',child,'r');
   try{
    const opened=await one(sftp,'fstat',f);need(opened.isFile()&&same(attrs,opened),'THEME_SOURCE_CHANGED');
    const output=await fs.open(dst,'wx',0o600);
    const digest=hash();const buf=Buffer.alloc(64*1024);
    try{
     let off=0;
     while(off<attrs.size){
      stop(signal);
      const want=Math.min(buf.length,attrs.size-off),[n]=await call(sftp,'read',f,buf,0,want,off);
      need(Number.isSafeInteger(n)&&n>0&&n<=want,'THEME_SHORT_READ');
      const {bytesWritten}=await output.write(buf,0,n,off);
      need(bytesWritten===n,'THEME_SHORT_WRITE');digest.update(buf.subarray(0,n));off+=n;
     }
    }finally{await output.close();}
    const last=await one(sftp,'fstat',f), named=await one(sftp,'lstat',child);
    need(last.isFile()&&named.isFile()&&same(attrs,last)&&same(attrs,named),'THEME_SOURCE_CHANGED');
    files.set(rel,{size:attrs.size,sha256:digest.digest('hex')});
   }finally{await one(sftp,'close',f);}
  }
  const names=(await one(sftp,'readdir',remote)).map(v=>v.filename).sort();
  need(names.length===list.length&&JSON.stringify(names)===JSON.stringify(list.map(v=>v.filename).sort()),'THEME_SOURCE_CHANGED');
 };
 await walk(base,out,slug,0);
 need(files.has(slug+'/style.css')&&files.has(slug+'/functions.php'),'THEME_WRONG_SOURCE');
 return {files,dirs,total,slug};
}

export async function verifyArchive(archive,dest,manifest,signal){
 let fileCount=0,dirCount=0,total=0;
 const seen=new Set();
 const {slug}=manifest;need(validThemeSlug(slug),'THEME_SCOPE_INVALID');
 const z=await new Promise((ok,fail)=>yauzl.open(archive,{lazyEntries:true,autoClose:false,strictFileNames:true,validateEntrySizes:true},(e,o)=>e?fail(e):ok(o)));
 const stream=await fs.open(archive,'r');
 try {
  need(z.entryCount===manifest.files.size+manifest.dirs.size,'THEME_ZIP_COUNT_MISMATCH');
  await fs.mkdir(dest,{mode:0o700});
  await new Promise((resolve,reject)=>{
   z.once('error',reject);z.once('end',resolve);
   z.on('entry',entry=>{(async ()=>{
    stop(signal);
    const n=entry.fileName,dir=n.endsWith('/'),parts=(dir?n.slice(0,-1):n).split('/');
    need(parts.every(safe)&&parts[0]===slug&&!seen.has(keyOf(n)),'THEME_ZIP_INVALID_PATH');
    seen.add(keyOf(n));
    const kind=(entry.externalFileAttributes>>>16)&0o170000;
    need((entry.generalPurposeBitFlag&1)===0&&kind===(dir?0o040000:0o100000),'THEME_ZIP_UNSAFE_TYPE');
    const to=path.join(dest,...parts);
    if(dir){need(manifest.dirs.has(n)&&entry.uncompressedSize===0,'THEME_ZIP_EXTRA_DIRECTORY');await fs.mkdir(to,{mode:0o700});dirCount++;}
    else{
     const expected=manifest.files.get(n);
     need(expected&&entry.uncompressedSize===expected.size&&total+expected.size<=MAX_BYTES,'THEME_ZIP_SIZE_MISMATCH');
     const digest=hash();let bytes=0;
     const measure=new Transform({transform(b,_e,cb){
      bytes+=b.length;
      if(bytes>expected.size){cb(new Error('THEME_ZIP_SIZE_MISMATCH'));return;}
      digest.update(b);cb(null,b);
     }});
     const source=await new Promise((ok,fail)=>z.openReadStream(entry,(e,s)=>e?fail(e):ok(s)));
     await pipeline(source,measure,createWriteStream(to,{flags:'wx',mode:0o600}),{signal});
     need(bytes===expected.size&&digest.digest('hex')===expected.sha256,'THEME_ZIP_HASH_MISMATCH');
     const restored=hash();let restoredBytes=0;
     for await(const b of createReadStream(to)){stop(signal);restoredBytes+=b.length;restored.update(b);}
     need(restoredBytes===expected.size&&restored.digest('hex')===expected.sha256,'THEME_RESTORED_HASH_MISMATCH');
     total+=bytes;fileCount++;
    }
    z.readEntry();
   })().catch(reject);});
   z.readEntry();
  });
  need(fileCount===manifest.files.size&&dirCount===manifest.dirs.size&&total===manifest.total,'THEME_ZIP_MANIFEST_MISMATCH');
  const digest=hash();
  for await(const chunk of stream.createReadStream({autoClose:false})){stop(signal);digest.update(chunk);}
  return {files:fileCount,directories:dirCount,source_bytes:total,archive_sha256:digest.digest('hex')};
 }finally{z.close();await stream.close();}
}

export async function verifyThemeSnapshot(sftp,root,{signal,saveVerified,site,slug}={}){
 need(validThemeSlug(slug), 'THEME_SCOPE_INVALID');
 const start=performance.now();
 const work=await fs.mkdtemp(path.join(tmpdir(),'hmp-theme-'));
 try{
  const free=await fs.statfs(work,{bigint:true});
  need(free.bavail*free.bsize>=3n*BigInt(MAX_BYTES)+32n*1024n*1024n,'THEME_PRIVATE_SPACE_INSUFFICIENT');
  const manifest=await snapshotTheme(sftp,root,path.join(work,slug),slug,signal);
  const readDone=performance.now();
  const archive=path.join(work,'theme.zip');
  await run('/usr/bin/zip',['-q','-r','-X',archive,slug],{cwd:work,env:{PATH:'/usr/bin:/bin',LC_ALL:'C.UTF-8'},signal,timeout:45000,maxBuffer:65536});
  const zipDone=performance.now();
  const {size}=await fs.stat(archive);
  need(size>0&&size<=MAX_BYTES+16*1024*1024,'THEME_ZIP_SIZE_LIMIT');
  const verified=await verifyArchive(archive,path.join(work,'comparison'),manifest,signal);
  const comparisonDone=performance.now();
  const receipt=saveVerified?await saveVerified(archive,{size_bytes:size,sha256:verified.archive_sha256,signal}):undefined;
  return {status:'PRIVATE_THEME_ARCHIVE_COMPARED',...(receipt?{receipt}:{}),site,theme:slug,archive_bytes:size,...verified,source_read_ms:Math.round(readDone-start),archive_ms:Math.round(zipDone-readDone),comparison_ms:Math.round(comparisonDone-zipDone),
   total_ms:Math.round(performance.now()-start),isolated_extraction_verified:true,download_available:false,website_changed:false,restore_tested:false};
 }finally{await fs.rm(work,{recursive:true,force:true});}
}
