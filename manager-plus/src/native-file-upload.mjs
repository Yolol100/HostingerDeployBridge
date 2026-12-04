import {GateError,need,obj,domain,filePath,sha,safeUrl,httpsBytes,jsonRequest,DOMAIN} from './security.mjs';

const API='https://developers.hostinger.com/api/hosting/v1/files/upload-urls';
const HASH=/^[a-f0-9]{64}$/;
const ACCOUNT=/^[A-Za-z0-9_-]{1,128}$/;
const MAX=8*1024*1024;
const credential=v=>typeof v==='string'&&v.length>0&&v.length<=8192&&/^[\x21-\x7e]+$/.test(v);

// Provider-native single-file TUS transport, based on @hostinger/mcp 6.10.0
// and its documented POST /files/upload-urls contract. Deliberately NOT an
// exposed MCP tool. The caller must provide a trusted approval/backup/lease
// adapter before this component can ever be enabled in a deployment.
export function createHostingerTusTransport({token,allowedHosts,authorizeTarget,request=httpsBytes,requestCredentials=jsonRequest}){
 need(typeof token==='string'&&token.length>=16&&token.length<=8192&&!/[\r\n]/.test(token),'MISSING_HOSTINGER_TOKEN');
 need(Array.isArray(allowedHosts)&&allowedHosts.length>=1&&allowedHosts.length<=32&&new Set(allowedHosts).size===allowedHosts.length&&allowedHosts.every(h=>typeof h==='string'&&DOMAIN.test(h)),'INVALID_UPLOAD_HOST_ALLOWLIST');
 need(typeof authorizeTarget==='function'&&typeof request==='function'&&typeof requestCredentials==='function','NATIVE_UPLOAD_NOT_CONFIGURED');
 const hosts=Object.freeze([...allowedHosts]);
 return async function upload(args){
  obj(args,['site','path','username','parent','provider_path','data','sha256','baseline_sha256','approval_sha256']);
  domain(args.site);domain(args.parent);filePath(args.path);filePath(args.provider_path);
  need(ACCOUNT.test(args.username??'')&&typeof args.username==='string','INVALID_UPLOAD_ACCOUNT');
  need(args.site===args.parent?args.provider_path===args.path:args.site.endsWith('.'+args.parent)&&args.provider_path.endsWith('/'+args.path),'INVALID_UPLOAD_TARGET');
  need(Buffer.isBuffer(args.data)&&args.data.length>0&&args.data.length<=MAX&&HASH.test(args.sha256??'')&&HASH.test(args.approval_sha256??'')&&(args.baseline_sha256===null||HASH.test(args.baseline_sha256??'')),'INVALID_UPLOAD_PAYLOAD');
  // Copy bytes before awaiting a caller-supplied adapter to prevent mutation.
  const data=Buffer.from(args.data);need(sha(data)===args.sha256,'UPLOAD_PAYLOAD_DIGEST_MISMATCH');
  const target=Object.freeze({site:args.site,path:args.path,username:args.username,parent:args.parent,provider_path:args.provider_path,size_bytes:data.length,sha256:args.sha256,baseline_sha256:args.baseline_sha256,approval_sha256:args.approval_sha256});
  const binding=sha(Buffer.from(JSON.stringify(target)));
  // A trusted adapter must resolve exact account/root, exclude nested sites,
  // hold a real writer lease, verify current baseline, preserve exact original
  // bytes durably for replacement, and consume independent owner approval.
  const grant=await authorizeTarget(target,binding);
  need(grant&&typeof grant==='object'&&typeof grant.release==='function','NATIVE_UPLOAD_AUTHORIZATION_REQUIRED');
  let writeStarted=false;
  async function held(){
   try{need(await grant.assertHeld()===true,'NATIVE_UPLOAD_LEASE_NOT_HELD')}
   catch{throw new GateError(writeStarted?'NATIVE_UPLOAD_UNCERTAIN_RECONCILE_NO_RETRY':'NATIVE_UPLOAD_LEASE_NOT_HELD')}
  }
  try{
   need(grant.target_sha256===binding&&grant.approval_consumed===true&&grant.baseline_verified===true&&grant.root_isolation_verified===true&&typeof grant.assertHeld==='function'&&typeof grant.readback==='function','NATIVE_UPLOAD_AUTHORIZATION_REQUIRED');
   need(target.baseline_sha256===null||grant.backup_sha256===target.baseline_sha256&&grant.backup_durable===true,'NATIVE_UPLOAD_BACKUP_REQUIRED');
   await held();
   let creds;
   try{
    creds=await requestCredentials(API,{hosts:['developers.hostinger.com'],method:'POST',headers:{Authorization:'Bearer '+token,Accept:'application/json','Content-Type':'application/json'},body:Buffer.from(JSON.stringify({username:target.username,domain:target.parent})),limit:65536,timeout:15000,statuses:[200]});
   }catch{throw new GateError('NATIVE_UPLOAD_CREDENTIALS_UNAVAILABLE')}
   need(creds&&credential(creds.auth_key)&&credential(creds.rest_auth_key)&&typeof creds.url==='string','INVALID_UPLOAD_CREDENTIALS');
   // Never accept a caller-supplied URL, redirect, credentials in a URL,
   // arbitrary host suffix or unverified upload endpoint.
   const base=safeUrl(creds.url,hosts,false);
   need(!/%|\\/.test(base.pathname)&&base.href===creds.url&&base.pathname.split('/').every(x=>x===''||/^[A-Za-z0-9_.~-]+$/.test(x)&&x!=='.'&&x!=='..'),'INVALID_UPLOAD_ENDPOINT');
   const raw=base.href.replace(/\/$/,'')+'/'+target.provider_path.split('/').map(encodeURIComponent).join('/')+'?override=true';
   const url=safeUrl(raw,hosts,true);need(url.origin===base.origin&&url.search==='?override=true'&&url.pathname===base.pathname.replace(/\/$/,'')+'/'+target.provider_path,'INVALID_UPLOAD_ENDPOINT');
   const headers={'X-Auth':creds.auth_key,'X-Auth-Rest':creds.rest_auth_key,'Tus-Resumable':'1.0.0'};
   await held();
   // Hostinger's documented route uses override=true. It is not a
   // conditional write. Never start POST unless the real held lease and
   // baseline/backup gate above have passed, even for a new file.
   writeStarted=true;
   try{
    await request(url.href,{hosts,method:'POST',headers:{...headers,'Upload-Length':String(data.length),'Upload-Offset':'0','Content-Length':'0'},body:Buffer.alloc(0),limit:65536,timeout:15000,statuses:[201]});
    await held();
    const response=await request(url.href,{hosts,method:'PATCH',headers:{...headers,'Content-Type':'application/offset+octet-stream','Upload-Offset':'0','Content-Length':String(data.length)},body:data,limit:65536,timeout:25000,statuses:[204],captureUploadOffset:true});
    need(response&&response.uploadOffset===String(data.length),'NATIVE_UPLOAD_OFFSET_MISMATCH');
    await held();
    const observed=await grant.readback(target);
    need(observed?.sha256===target.sha256&&observed?.size_bytes===target.size_bytes&&observed?.exact_bytes_verified===true,'NATIVE_UPLOAD_READBACK_MISMATCH');
    await held();
    return {status:'NATIVE_UPLOAD_EXACT_READBACK_VERIFIED',site:target.site,path:target.path,sha256:target.sha256,size_bytes:target.size_bytes,transport:'hostinger_tus_https',readback_verified:true};
   }catch{throw new GateError('NATIVE_UPLOAD_UNCERTAIN_RECONCILE_NO_RETRY')}
  }finally{
   try{need(await grant.release()===true,'NATIVE_UPLOAD_LEASE_RELEASE_UNCERTAIN')}
   catch{throw new GateError('NATIVE_UPLOAD_LEASE_RELEASE_UNCERTAIN')}
  }
 };
}
