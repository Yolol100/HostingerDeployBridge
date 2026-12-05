import {GateError,need,sha} from './security.mjs';

export const CANARY_SITE='test.concept-webactueel-4.com';
export const CANARY_DIR='hmp-qa-sftp-proef';
const NAME='bewijs.txt';
const V1=Buffer.from('Hosting Manager Plus SFTP-proef: versie 1.\n');
const V2=Buffer.from('Hosting Manager Plus SFTP-proef: versie 2.\n');
export const CANARY_PLAN=Object.freeze({
 site:CANARY_SITE,directory:CANARY_DIR,file:NAME,
 original_sha256:sha(V1),replacement_sha256:sha(V2)
});
export const CANARY_APPROVAL=sha(JSON.stringify(CANARY_PLAN));

function call(s,method,...args){
 return new Promise((resolve,reject)=>{
  try{s[method](...args,(err,...v)=>err?reject(err):resolve(v[0]));}catch(e){reject(e);}
 });
}
async function absent(s,p){
 try{await call(s,'lstat',p);return false;}catch(e){if(e?.code===2)return true;throw e;}
}
async function checkFolder(s,p){const a=await call(s,'lstat',p);need(a?.isDirectory()&&(a.mode&0o777)===0o700&&await call(s,'realpath',p)===p,'CANARY_UNSAFE_FOLDER');}
async function openWrite(s,p,data,mode='wx'){
 const h=await call(s,'open',p,mode,{mode:0o600});
 try{await call(s,'write',h,data,0,data.length,0);}finally{await call(s,'close',h);}
}
async function getBytes(s,p,n){
 const a=await call(s,'lstat',p);
 need(a?.isFile()&&(a.mode&0o777)===0o600&&a.size===n&&await call(s,'realpath',p)===p,'CANARY_UNSAFE_FILE');
 const h=await call(s,'open',p,'r');
 try{
  const b=Buffer.alloc(n);
  for(let pos=0;pos<n;){
   const got=await call(s,'read',h,b,pos,n-pos,pos);
   need(Number.isInteger(got)&&got>0&&got<=n-pos,'CANARY_SHORT_READ');
   pos+=got;
  }
  const stat=await call(s,'fstat',h);
  need(stat?.isFile()&&stat.size===n&&stat.mtime===a.mtime,'CANARY_FILE_CHANGED');
  return b;
 }finally{await call(s,'close',h);}
}
async function verified(s,p,expected){
 const got=await getBytes(s,p,expected.length);
 need(sha(got)===sha(expected),'CANARY_HASH_MISMATCH');
 return got;
}
async function replace(s,d,p,baseline,bytes){
 await checkFolder(s,d);
 await verified(s,p,baseline);
 // Same-size synthetic fixture in a new 0700 directory only. This is not
 // a general atomic replace implementation and must never target user files.
 need(bytes.length===baseline.length,'CANARY_SIZE_MISMATCH');
 await openWrite(s,p,bytes,'r+');
 await verified(s,p,bytes);
}
export async function executeSftpCanary(s,root,approval){
 need(approval===CANARY_APPROVAL,'CANARY_APPROVAL_REQUIRED');
 // The caller must additionally pin root to the independently resolved staging
 // identity. Never accept user-supplied paths; only a newly created directory.
 const d=root+'/'+CANARY_DIR,p=d+'/'+NAME;
 let created=false;
 try{
  need(await call(s,'realpath',root)===root,'CANARY_ROOT_MISMATCH');
  need(await absent(s,d),'CANARY_FIXTURE_ALREADY_EXISTS');
  await call(s,'mkdir',d,{mode:0o700});created=true;
  await checkFolder(s,d);
  await openWrite(s,p,V1);
  const original=await verified(s,p,V1);
  await replace(s,d,p,original,V2);
  await replace(s,d,p,V2,original);
  await checkFolder(s,d);await verified(s,p,original);
  await call(s,'unlink',p);
  need(await absent(s,p),'CANARY_DELETE_NOT_VERIFIED');
  await call(s,'rmdir',d);
  need(await absent(s,d),'CANARY_CLEANUP_NOT_VERIFIED');
  return {status:'SFTP_CANARY_PASS',...CANARY_PLAN,uploaded:true,overwritten:true,restored:true,deleted:true,cleanup_verified:true};
 }catch(e){
  if(created)throw new GateError('CANARY_STOPPED_CHECK_OWN_FIXTURE');
  throw e instanceof GateError?e:new GateError('CANARY_SFTP_UNAVAILABLE');
 }
}
