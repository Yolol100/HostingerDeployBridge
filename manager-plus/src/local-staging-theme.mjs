import fs from 'node:fs/promises';
import { constants as C } from 'node:fs';
import path from 'node:path/posix';
import { need } from './security.mjs';

const DIR = C.O_RDONLY | C.O_DIRECTORY | C.O_NOFOLLOW;
const LEAF = C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK;
const proc = fd => '/proc/self/fd/' + fd;
const validPart = p => typeof p === 'string' && p.length > 0 && p !== '.' && p !== '..' && !/[\\/\x00]/.test(p);
const identity = (a,b) => a.dev === b.dev && a.ino === b.ino;

// A fixed read-only adapter for the existing staging snapshot. Paths are
// resolved relative to open directory descriptors; symlinks are not followed.
export async function withLocalStagingTheme(root,slug,callback){
 const uid = process.getuid?.();
 need(process.platform==='linux'&&Number.isSafeInteger(uid)&&path.isAbsolute(root)&&path.normalize(root)===root&&root!=='/'&&
   root.split('/').slice(1).every(validPart)&&/^[a-z0-9][a-z0-9-]{0,62}$/.test(slug),'THEME_LOCAL_SCOPE');
 const theme = root+'/wp-content/themes/'+slug;
 const prefix = [root,root+'/wp-content',root+'/wp-content/themes'];
 const opened = new Set();
 const start = await fs.open('/',DIR);
 let base=start;
 try{
  for(const entry of root.split('/').slice(1)){
   const next=await fs.open(proc(base.fd)+'/'+entry,DIR);
   if(base!==start)await base.close();
   base=next;
  }
  need((await base.stat()).uid===uid&&await fs.realpath(proc(base.fd))===root,'THEME_LOCAL_ROOT_MISMATCH');
  const inside = p => {
   need(typeof p==='string'&&(prefix.includes(p)||p===theme||p.startsWith(theme+'/')),'THEME_LOCAL_SCOPE');
   const parts=p===root?[]:p.slice(root.length+1).split('/');
   need(parts.length<=36&&parts.every(validPart),'THEME_LOCAL_SCOPE');
   return parts;
  };
  const using = async (p, directory, action) => {
   const parts=inside(p);
   let parent=base, file;
   try{
    if(!parts.length)return await action(base,await base.stat());
    for(const entry of parts.slice(0,-1)){
     const next=await fs.open(proc(parent.fd)+'/'+entry,DIR);
     if(parent!==base)await parent.close();
     parent=next;
     const st=await parent.stat();
     need(st.uid===uid&&!(st.mode&0o7000),'THEME_LOCAL_UNSAFE_ENTRY');
    }
    const target=proc(parent.fd)+'/'+parts.at(-1);
    const before=await fs.lstat(target);
    need((directory ? before.isDirectory() : before.isDirectory()||before.isFile())&&
     before.uid===uid&&!(before.mode&0o7000)&&(!before.isFile()||before.nlink===1),'THEME_LOCAL_UNSAFE_ENTRY');
    file=await fs.open(target,before.isDirectory()?DIR:LEAF);
    const current=await file.stat();
    need(identity(before,current)&&current.uid===uid&&current.mode===before.mode&&current.nlink===before.nlink,'THEME_LOCAL_SOURCE_CHANGED');
    if(await fs.realpath(proc(file.fd))!==p)throw Error('THEME_LOCAL_SOURCE_CHANGED');
    const result=await action(file,current);
    if(opened.has(file))file=undefined;
    return result;
   }finally{
    await file?.close();
    if(parent!==base)await parent.close();
   }
  };
  const adapt=fn=>(...args)=>{const cb=args.pop();Promise.resolve().then(()=>fn(...args)).then(v=>cb(null,v),cb);};
  const get=handle=>{need(opened.has(handle),'THEME_LOCAL_HANDLE');return handle;};
  const api={
   lstat:adapt(p=>using(p,false,(_f,s)=>s)),realpath:adapt(p=>using(p,false,()=>p)),
   readdir:adapt(p=>using(p,true,async f=>(await fs.readdir(proc(f.fd))).map(filename=>({filename})))),
   open:adapt((p,mode)=>{need(mode==='r','THEME_LOCAL_READ_ONLY');return using(p,false,(f,s)=>{need(s.isFile(),'THEME_LOCAL_UNSAFE_ENTRY');opened.add(f);return f;});}),
   fstat:adapt(f=>get(f).stat()),
   close:adapt(async f=>{await get(f).close();opened.delete(f);}),
   read(f,b,o,l,p,cb){Promise.resolve().then(()=>get(f).read(b,o,l,p)).then(v=>cb(null,v.bytesRead),cb);}
  };
  return await callback(api);
 }finally{
  try{await Promise.allSettled([...opened].map(f=>f.close()));}
  finally{try{if(base!==start)await base.close();}finally{await start.close();}}
 }
}
