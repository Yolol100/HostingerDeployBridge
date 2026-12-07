import fs from 'node:fs/promises';
import {constants as C} from 'node:fs';
import {spawn} from 'node:child_process';
import {GateError,need} from './security.mjs';

// Stable inode, never unlinked. The helper owns a duplicate of the already
// validated descriptor. The kernel releases the lock when its pipe closes.
export async function withPrivateArchiveLock(file,operation){
 need(process.platform==='linux','ARCHIVE_LOCK_UNAVAILABLE');
 const fd=await fs.open(file,C.O_CREAT|C.O_RDWR|C.O_NOFOLLOW|C.O_NONBLOCK,0o600);
 let child,closed,ready,timer,ending=false;
 const lost=new AbortController();
 try{
  const st=await fd.stat();
  need(st.isFile()&&st.uid===process.getuid()&&(st.mode&0o777)===0o600&&st.nlink===1,'ARCHIVE_LOCK_INVALID');
  try{
   child=spawn('/bin/sh',['-c','/usr/bin/flock -n -E 75 3 || exit $?; printf "LOCKED\\n"; exec /usr/bin/cat >/dev/null'],
    {stdio:['pipe','pipe','ignore',fd.fd],env:{PATH:'/usr/bin:/bin'}});
   let got=false;closed=new Promise(resolve=>child.once('close',resolve));
   ready=new Promise((resolve,reject)=>{
    const fail=code=>reject(new GateError(code===75?'ARCHIVE_VAULT_BUSY':'ARCHIVE_LOCK_UNAVAILABLE'));
    child.once('error',fail);
    child.once('exit',code=>{if(!got)fail(code);if(!ending)lost.abort(new GateError('ARCHIVE_LOCK_LOST'));});
    child.stdout.once('data',b=>{
     if(String(b)!=='LOCKED\n'){fail();return;}
     got=true;resolve();
    });
    timer=setTimeout(()=>fail(),3000);timer.unref();
   });
   child.stdin.on('error',()=>{if(!ending)lost.abort(new GateError('ARCHIVE_LOCK_LOST'));});
   // Observe the handshake before closing the parent descriptor.
   await ready;
   clearTimeout(timer);
  }finally{await fd.close();}
  lost.signal.throwIfAborted();
  const result=await operation(lost.signal);
  lost.signal.throwIfAborted();
  return result;
 }finally{
  clearTimeout(timer);ending=true;lost.abort(new GateError('ARCHIVE_LOCK_LOST'));
  if(!child){await fd.close().catch(()=>{});}
  else{
   child.stdin.end();
   const kill=setTimeout(()=>child.kill('SIGKILL'),3000);kill.unref();
   try{await closed;}finally{clearTimeout(kill);}
  }
 }
}
