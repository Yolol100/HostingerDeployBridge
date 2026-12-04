import http from 'node:http';
import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {createPublicKey,verify,randomUUID} from 'node:crypto';
import {GateError,need,obj,domain,sha,safeUrl} from './security.mjs';
import {providerRoot} from './provider.mjs';
import {ScopedStorage} from './core.mjs';

const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const nowSeconds=()=>Math.floor(Date.now()/1000);
const bytes=v=>Buffer.from(JSON.stringify(v));
const code=e=>e instanceof GateError&&/^[A-Z0-9_]{1,100}$/.test(e.code)?e.code:['EACCES','ENOENT','EPERM','EROFS','EEXIST'].includes(e?.code)?'BOOTSTRAP_FS_'+e.code:'BOOTSTRAP_FAILED';
const absent=async file=>{try{await fs.lstat(file);return false}catch(e){if(e.code==='ENOENT')return true;throw e}};
async function syncDir(dir){const h=await fs.open(dir,FC.O_RDONLY|FC.O_DIRECTORY|FC.O_NOFOLLOW);try{await h.sync()}finally{await h.close()}}
function send(res,status,value){const data=bytes(value);res.writeHead(status,{'Content-Type':'application/json','Content-Length':data.length,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(data)}
// Temporary isolated deployment acceptance diagnostic. This is NOT the
// production dispatcher, does not accept arbitrary paths or return file
// content, has no provider credential and cannot change any website.
export function createBootstrapWorker({config,now=nowSeconds,homeBase='/home'}){
 obj(config,['public_url','account','site','parent','root','parentRoot','file','expected_size','public_jwk','expires_at']);
 const url=new URL(config.public_url);safeUrl(config.public_url,[url.hostname],false);
 need(url.origin===config.public_url&&/^[A-Za-z0-9_-]{1,128}$/.test(config.account),'INVALID_BOOTSTRAP_CONFIG');
 domain(config.site);domain(config.parent);
 const home=path.posix.join(homeBase,config.account),parentRoot=path.posix.join(home,'domains',config.parent,'public_html');
 providerRoot(config.root);providerRoot(config.parentRoot);
 need(config.parentRoot===parentRoot&&config.site.endsWith('.'+config.parent)&&config.root.startsWith(parentRoot+'/')&&config.root!==parentRoot&&['index.php','readme.html','license.txt'].includes(config.file)&&Number.isSafeInteger(config.expected_size)&&config.expected_size>0&&config.expected_size<=65536,'INVALID_BOOTSTRAP_TARGET');
 need(Number.isSafeInteger(config.expires_at)&&config.expires_at>now()&&config.expires_at<=now()+86400,'INVALID_BOOTSTRAP_EXPIRY');
 obj(config.public_jwk,['kty','n','e']);need(config.public_jwk.kty==='RSA','INVALID_BOOTSTRAP_KEY');
 const key=createPublicKey({key:config.public_jwk,format:'jwk'});
 need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048,'INVALID_BOOTSTRAP_KEY');
 const target=Object.freeze({...config}),digest=sha(bytes(config)),instance=randomUUID(),aud=url.origin+'/v1/bootstrap',stateDir=path.posix.join(home,'.hmp-worker-bootstrap-v1'),marker=path.join(stateDir,'marker.json'),receipt=path.join(stateDir,'restore-receipt.json');
 const storage=new ScopedStorage({provider:null,policies:new Map(),stateDir,enabled:true});
 const scope={site:{root:target.root,parentRoot:target.parentRoot},policy:{prefixes:[target.file]}};
 function owned(st){need(typeof process.getuid==='function'&&process.getuid()!==0&&st.uid===process.getuid(),'BOOTSTRAP_RUNTIME_OWNER_MISMATCH')}
 async function privateState(create){
  const h=await fs.lstat(home);owned(h);need(h.isDirectory()&&!h.isSymbolicLink()&&(h.mode&0o022)===0&&await fs.realpath(home)===home,'BOOTSTRAP_UNSAFE_ACCOUNT_HOME');
  if(create){try{await fs.mkdir(stateDir,{mode:0o700});await syncDir(home)}catch(e){if(e.code!=='EEXIST')throw e}}
  const st=await storage.privateState();owned(st);return st;
 }
 async function siteDigest(state){
  // Only the exact preselected benign file is inspected. Read only.
  const s=await storage.snapshot(scope,target.file);
  need(s.meta!==null&&s.meta.size===target.expected_size,'BOOTSTRAP_FILE_BASELINE_MISMATCH');
  return {site_file_read_verified:true,site_file_sha256:s.meta.sha256,site_file_size:s.meta.size,same_filesystem:state.dev===s.parent.dev};
 }
 async function writeOnce(file,data){
  const h=await fs.open(file,FC.O_CREAT|FC.O_EXCL|FC.O_WRONLY|FC.O_NOFOLLOW,0o600);
  try{await h.writeFile(data);await h.sync()}finally{await h.close()}await syncDir(stateDir);
 }
 async function readExact(file){
  const h=await fs.open(file,FC.O_RDONLY|FC.O_NOFOLLOW);
  try{const a=await h.stat();owned(a);need(a.isFile()&&a.nlink===1&&(a.mode&0o077)===0&&a.size<=4096,'BOOTSTRAP_UNSAFE_PRIVATE_MARKER');
   const buf=Buffer.alloc(a.size+1);let n=0;while(n<buf.length){const r=await h.read(buf,n,buf.length-n,n);if(!r.bytesRead)break;n+=r.bytesRead}
   const b=await h.stat(),c=await fs.lstat(file),same=x=>['dev','ino','uid','gid','mode','size','mtimeMs','nlink'].every(k=>x[k]===a[k]);
   need(n===a.size&&same(b)&&same(c),'BOOTSTRAP_MARKER_CHANGED');return buf.subarray(0,n);
  }finally{await h.close()}
 }
 async function dispatch(v){
  const state=await privateState(v.action==='begin'),site=await siteDigest(state),base={...site,website_changed:false,write_access_verified:false,provider_mapping_source:'externally_verified_snapshot',replica_sharing_verified:false};
  if(v.action==='begin'){
   need(await absent(receipt)&&await absent(marker),'BOOTSTRAP_ALREADY_STARTED');
   const data=bytes({schema:1,config_sha256:digest,instance,nonce:v.nonce,site_file_sha256:site.site_file_sha256,created_at:now()});
   await writeOnce(marker,data);need((await readExact(marker)).equals(data),'BOOTSTRAP_MARKER_READBACK_MISMATCH');
   return {...base,status:'PRIVATE_MARKER_CREATED',marker_sha256:sha(data),persistence_observed:false};
  }
  const data=await readExact(marker);need(sha(data)===v.marker_sha256,'BOOTSTRAP_MARKER_DIGEST_MISMATCH');
  const r=JSON.parse(data.toString('utf8'));obj(r,['schema','config_sha256','instance','nonce','site_file_sha256','created_at']);
  need(r.schema===1&&r.config_sha256===digest&&UUID.test(r.instance)&&UUID.test(r.nonce)&&r.site_file_sha256===site.site_file_sha256,'BOOTSTRAP_BASELINE_CHANGED');
  const different=r.instance!==instance;
  if(v.action==='verify')return {...base,status:different?'PRIVATE_MARKER_OBSERVED_DIFFERENT_INSTANCE':'PRIVATE_MARKER_OBSERVED_SAME_INSTANCE',marker_sha256:sha(data),persistence_observed:different};
  need(different,'BOOTSTRAP_RESTART_REQUIRED');
  // Only the probe-created private file is removed; a durable receipt is
  // retained so an uncertain restore cannot be retried automatically.
  await writeOnce(receipt,bytes({schema:1,marker_sha256:v.marker_sha256,nonce:v.nonce}));
  need((await readExact(marker)).equals(data),'BOOTSTRAP_MARKER_CHANGED');
  await fs.unlink(marker);await syncDir(stateDir);need(await absent(marker),'BOOTSTRAP_RESTORE_NOT_VERIFIED');
  return {...base,status:'PRIVATE_MARKER_RESTORED_TO_ABSENT',persistence_observed:true,private_restore_verified:true};
 }
 const server=http.createServer({maxHeaderSize:16384,requestTimeout:10000,headersTimeout:5000},async(req,res)=>{
  try{
   if(req.headers.host!==url.host)return send(res,403,{error:'BOOTSTRAP_HOST_MISMATCH'});
   if(req.method==='GET'&&req.url==='/healthz')return send(res,now()<target.expires_at?200:503,{service:'Hostinger Manager Plus Worker',mode:'bootstrap_diagnostics',status:now()<target.expires_at?'diagnostics_only':'expired',write_access_verified:false});
   if(req.method!=='POST'||req.url!=='/v1/bootstrap')return send(res,503,{error:'PRODUCTION_DISPATCH_DISABLED'});
   if(now()>=target.expires_at)return send(res,503,{error:'BOOTSTRAP_EXPIRED'});
   let v;try{
    const len=req.headers['content-length'],sig=req.headers['x-hmp-signature'];
    need(req.headers['content-type']==='application/json'&&req.headers['transfer-encoding']===undefined&&req.headers['content-encoding']===undefined&&typeof len==='string'&&/^\d+$/.test(len)&&Number(len)>0&&Number(len)<=2048&&typeof sig==='string'&&/^[A-Za-z0-9_-]{100,1024}$/.test(sig),'INVALID_BOOTSTRAP_AUTH');
    let n=0;const chunks=[];for await(const c of req){n+=c.length;need(n<=Number(len),'INVALID_BOOTSTRAP_AUTH');chunks.push(c)}need(n===Number(len),'INVALID_BOOTSTRAP_AUTH');
    const raw=Buffer.concat(chunks),signature=Buffer.from(sig,'base64url');
    need(signature.toString('base64url')===sig&&verify('RSA-SHA256',raw,key,signature),'INVALID_BOOTSTRAP_AUTH');
    v=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
    need(['begin','verify','restore'].includes(v.action),'INVALID_BOOTSTRAP_AUTH');
    obj(v,v.action==='begin'?['action','aud','iat','exp','nonce']:['action','aud','iat','exp','nonce','marker_sha256']);
    const t=now();need(v.aud===aud&&UUID.test(v.nonce)&&Number.isSafeInteger(v.iat)&&Number.isSafeInteger(v.exp)&&v.iat<=t+5&&v.iat>=t-30&&v.exp>t&&v.exp<=v.iat+30&&(v.action==='begin'||HASH.test(v.marker_sha256)),'INVALID_BOOTSTRAP_AUTH');
   }catch{return send(res,401,{error:'BOOTSTRAP_AUTH_REJECTED'})}
   try{return send(res,200,await dispatch(v))}catch(e){return send(res,409,{error:code(e),website_changed:false,write_access_verified:false})}
  }catch(e){if(!res.headersSent)send(res,500,{error:code(e)});else res.end()}
 });
 server.keepAliveTimeout=1000;server.maxConnections=10;
 return {server};
}
