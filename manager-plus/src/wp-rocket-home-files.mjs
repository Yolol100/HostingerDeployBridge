import {GateError,need} from './security.mjs';
export const ROCKET_TEST7='test7.concept-webactueel-7.com';
export const ROCKET_TEST7_PARENT='concept-webactueel-7.com';
const parts=['wp-content','cache','wp-rocket',ROCKET_TEST7];
const names=['index-https.html','index-https.html_gzip'];
function call(s,m,p){
 return new Promise((resolve,reject)=>{
  need(typeof s[m]==='function','ROCKET_SFTP_UNAVAILABLE');
  s[m](p,(err,value)=>err?reject(err):resolve(value));
 });
}
async function stat(s,p){try{return await call(s,'lstat',p);}catch(e){if(e?.code===2)return null;throw e;}}
async function checkedPath(s,root){
 let p=root,a=await stat(s,p);
 need(a?.isDirectory()&&Number.isSafeInteger(a.uid)&&(a.mode&0o022)===0&&await call(s,'realpath',p)===p,'ROCKET_TEST7_PATH_UNVERIFIED');
 const uid=a.uid;
 for(const part of parts){
  p+='/'+part;a=await stat(s,p);
  need(a?.isDirectory()&&a.uid===uid&&(a.mode&0o022)===0&&await call(s,'realpath',p)===p,'ROCKET_TEST7_PATH_UNVERIFIED');
 }
 return {p,uid};
}
async function entry(s,p,uid){
 const a=await stat(s,p);
 if(!a)return null;
 need(a.isFile()&&a.uid===uid&&(a.mode&0o7022)===0&&Number.isSafeInteger(a.size)&&a.size>0&&a.size<=5*1024*1024&&Number.isSafeInteger(a.mtime)&&await call(s,'realpath',p)===p,'ROCKET_HOME_FILE_UNVERIFIED');
 return [a.uid,a.mode,a.size,a.mtime].join(':');
}
export async function purgeTest7RocketHomeFiles(s,root){
 need(/^\/home\/u[0-9]{1,20}\/domains\/concept-webactueel-7\.com\/public_html\/test7$/.test(root),'ROCKET_TEST7_ROOT_UNVERIFIED');
 const {p,uid}=await checkedPath(s,root);
 const paths=names.map(n=>p+'/'+n);
 const before=await Promise.all(paths.map(path=>entry(s,path,uid)));
 need(before.every(v=>v!==null),'ROCKET_HOME_BASELINE_MISSING');
 let started=false;
 try{
  for(let i=0;i<paths.length;i++){
   const current=await checkedPath(s,root);
   need(current.p===p&&current.uid===uid,'ROCKET_TEST7_PATH_UNVERIFIED');
   need(await entry(s,paths[i],uid)===before[i],'ROCKET_HOME_CHANGED');
   started=true;
   await call(s,'unlink',paths[i]);
   need(await stat(s,paths[i])===null,'ROCKET_HOME_REMOVAL_UNVERIFIED');
  }
  await checkedPath(s,root);
  need((await Promise.all(paths.map(path=>stat(s,path)))).every(v=>v===null),'ROCKET_HOME_REMOVAL_UNVERIFIED');
  return {status:'WP_ROCKET_TEST7_HOME_FILES_REMOVED',site:ROCKET_TEST7,page:'/',generated_files_removed:names.length,other_cache_purge_called:false};
 }catch(e){
  if(started)throw new GateError('ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY');
  throw e;
 }
}
