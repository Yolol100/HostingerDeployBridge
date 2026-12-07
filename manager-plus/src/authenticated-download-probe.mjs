import {pipeline} from 'node:stream/promises';
import {createHash,randomBytes} from 'node:crypto';
import {createPrivateSyntheticProbe,privateProbeContent} from './binary-download-probe.mjs';
import {need,sha} from './security.mjs';

export const SAVE_PROBE_NAME='prepare_authenticated_synthetic_save';
export const STAGING_SAVE_NAME='prepare_authenticated_concept4_css_save';
export const STAGING_SAVE_FILE='wp-content/themes/twentytwentyfive/style.css';
export const PACKAGE_SAVE_NAME='prepare_authenticated_staging_package_save';
export const PACKAGE_SAVE_FILE='license.txt';
// WordPress upstream 6.8/6.9 stock artifact; a different byte is never exposed.
export const CORE_BUTTONS_FIXTURE=Object.freeze({selector:'wp-core-buttons-6x',
 path:'wp-includes/css/buttons.min.css',filename:'buttons.min.css',size:6061,
 sha256:'d5a5fea14a12ec9ee91f044a7ff810602662c97d3fad8728497ea4e8c5aef0eb'});
export const APPROVED_CORE_CSS_PATH=/^wp-(?:includes|admin)\/css\/[a-z0-9][a-z0-9-]{0,63}\.min\.css(?![\s\S])/;
export const SAVE_PREFIX='/oauth/hmp-private-save/';
export const SAVE_STATE_PREFIX='hmpdl_';
const CALLBACK='/oauth/github/callback';
const idPattern=/^[A-Za-z0-9_-]{43}$/;
const TTL=5*60_000, CAP=12;
const flowCookie='__Host-hmp-dl-flow', grantCookie='__Host-hmp-dl-grant', sessionCookie='__Host-hmp-dl-session';
const SESSION_AGE=300, SESSION_CAP=4, SESSION_REUSES=6;
const random=()=>randomBytes(32).toString('base64url');
const digest=value=>createHash('sha256').update(value).digest('base64url');
const headers={'Cache-Control':'private, no-store, no-transform','Pragma':'no-cache',
 'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow',
 'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; form-action 'self' https://github.com; base-uri 'none'"};
function send(res,status,body='',extra={}){
 res.writeHead(status,{...headers,'Content-Type':'text/plain; charset=utf-8','Content-Length':Buffer.byteLength(body),...extra});
 res.end(body);
}
const cookie=(name,value,age,sameSite)=>name+'='+value+'; Path=/; Max-Age='+age+'; Secure; HttpOnly; SameSite='+sameSite;
function getCookie(req,name){
 const matches=(req.headers.cookie??'').split(';').map(s=>s.trim()).filter(s=>s.startsWith(name+'='));
 const v=matches.length===1?matches[0].slice(name.length+1):'';
 return idPattern.test(v)?v:null;
}
function form(res,action,heading,label,archive=false){
 return send(res,200,'<!doctype html><html lang="nl"><meta charset="utf-8"><title>'+heading+'</title><main><h1>'+heading+'</h1><p>'+(archive?'Dit is een gecontroleerde privé-ZIP. Je website wordt niet gewijzigd.':'Dit is één vast proefbestand. Er wordt niets op je website gewijzigd.')+'</p><form method="post" action="'+action+'"><button>'+label+'</button></form></main></html>',{'Content-Type':'text/html; charset=utf-8','Referrer-Policy':'same-origin'});
}

export function createAuthenticatedDownloadProbe({owner,origin,githubClientId,resolveGithubSubject,readStagingCss,packageDownload,reuseBrowserSession=false,verifiedArchive,now=Date.now}){
 need(/^[0-9]{1,20}$/.test(owner)&&new URL(origin).origin===origin&&origin.startsWith('https://')&&githubClientId,'SAVE_PROBE_CONFIG_INVALID');
 need(!(readStagingCss&&packageDownload),'SAVE_PROBE_CONFIG_INVALID');
 const fixed=createPrivateSyntheticProbe(owner);
 const intents=new Map(), flows=new Map(), browserSessions=new Map();
 need(!reuseBrowserSession||packageDownload?.approvedCss,'SAVE_PROBE_CONFIG_INVALID');
 const activeSession=req=>{
  if(!reuseBrowserSession)return null;
  const token=getCookie(req,sessionCookie), current=token?browserSessions.get(digest(token)):null;
  return current?.subject===owner&&current.exp>now()&&current.uses>0?current:null;
 };
 const makeSession=subject=>{
  const value=random();
  if(browserSessions.size>=SESSION_CAP)browserSessions.delete(browserSessions.keys().next().value);
  browserSessions.set(digest(value),{subject,exp:now()+SESSION_AGE*1000,uses:SESSION_REUSES});
  return cookie(sessionCookie,value,SESSION_AGE,'Strict');
 };
 const remove=(id,item)=>{if(item.state)flows.delete(item.state);intents.delete(id);};
 const issueArchive=async(actor,receiptId)=>{
  need(verifiedArchive&&actor?.subject===owner&&actor.scopes?.has('hosting:read'),'INSUFFICIENT_SCOPE');
  need(typeof receiptId==='string'&&idPattern.test(receiptId),'ARCHIVE_RECEIPT_INVALID');
  prune();need(intents.size<CAP,'SAVE_PROBE_BUSY');
  const f=await verifiedArchive.describe(receiptId,owner);
  need(f?.subject===owner&&Number.isSafeInteger(f.size_bytes)&&f.size_bytes>0&&f.size_bytes<=784*1024*1024&&
   typeof f.sha256==='string'&&/^[a-f0-9]{64}$/.test(f.sha256)&&Number.isSafeInteger(f.expires_at)&&f.expires_at>now(),'ARCHIVE_RECEIPT_INVALID');
  need(intents.size<CAP,'SAVE_PROBE_BUSY');
  const id=random(),filename='theme-verification.zip';
  const archiveExp=Math.min(now()+TTL,f.expires_at);
  intents.set(id,{phase:'issued',exp:archiveExp,archiveExp,subject:owner,archive:receiptId,sha256:f.sha256,size:f.size_bytes,filename,retryUsed:false});
  return {status:'PRIVATE_ARCHIVE_SAVE_READY',open_url:origin+SAVE_PREFIX+id,filename,size_bytes:f.size_bytes,sha256:f.sha256,website_changed:false};
 };
 const prune=()=>{
  for(const [id,item] of intents)if((item.archive&&item.phase==='downloading'?item.archiveExp:item.exp)<=now())remove(id,item);
  for(const [id,item] of browserSessions)if(item.exp<=now()||item.uses===0)browserSessions.delete(id);
 };
 const issueBrowserGrant=(res,id,item,limit,extra=[])=>{
  const grant=random();
  item.phase='ready';item.grant=digest(grant);item.exp=Math.min(item.exp,now()+120_000,limit);
  send(res,303,'',{Location:SAVE_PREFIX+id,'Set-Cookie':[...extra,cookie(grantCookie,grant,120,'Lax')]});
 };
 const deny=res=>send(res,403,'Geen toegang tot dit proefbestand.');
 const issue=(actor,site,path)=>readStagingCss||packageDownload?issueStaging(actor,site,path):record(actor,fixed(actor));
 const configuredCore=packageDownload?.coreButtons===true;
 const approvedCss=packageDownload?.approvedCss;
 need(!configuredCore||packageDownload.targets.size===1&&!approvedCss,'SAVE_PROBE_CONFIG_INVALID');
 need(!approvedCss||approvedCss.size>0&&approvedCss.size===packageDownload.targets.size&&[...approvedCss.keys()].every(site=>packageDownload.targets.has(site)),'SAVE_PROBE_CONFIG_INVALID');
 const filename=configuredCore?CORE_BUTTONS_FIXTURE.filename:packageDownload?PACKAGE_SAVE_FILE:readStagingCss?'style.css':'download-proof.bin';
 const readChecked=async(site,selected)=>{
  const pin=approvedCss?.get(site)?.files.get(selected);
  need(approvedCss?pin&&typeof selected==='string'&&APPROVED_CORE_CSS_PATH.test(selected):selected===undefined,'PACKAGE_SAVE_FILE_NOT_ALLOWED');
  const path=pin?selected:configuredCore?CORE_BUTTONS_FIXTURE.path:packageDownload?PACKAGE_SAVE_FILE:STAGING_SAVE_FILE;
  const file=packageDownload?await packageDownload.read(site,selected):await readStagingCss();
  need(file?.path===path&&typeof file.content==='string'&&
   Number.isSafeInteger(file.size_bytes)&&file.size_bytes>0&&file.size_bytes<=(packageDownload?32768:16384),'STAGING_SAVE_FILE_UNVERIFIED');
  const bytes=Buffer.from(file.content,'utf8');
  need(bytes.length===file.size_bytes&&sha(bytes)===file.sha256,'STAGING_SAVE_FILE_UNVERIFIED');
  if(configuredCore)need(bytes.length===CORE_BUTTONS_FIXTURE.size&&file.sha256===CORE_BUTTONS_FIXTURE.sha256,'PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED');
  if(pin)need(bytes.length===pin.size&&file.sha256===pin.sha256,'PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED');
  return {bytes,sha256:file.sha256,size_bytes:file.size_bytes,filename:pin?path.split('/').at(-1):filename};
 };
 const issueStaging=async(actor,site,path)=>{
  need(actor?.subject===owner&&actor.scopes?.has('hosting:read'),'INSUFFICIENT_SCOPE');
  if(packageDownload)need(packageDownload.targets.has(site),'PACKAGE_SAVE_SITE_NOT_ALLOWED');
  else need(site===undefined,'PACKAGE_SAVE_SITE_NOT_ALLOWED');
  prune();need(intents.size<CAP,'SAVE_PROBE_BUSY');
  return record(actor,await readChecked(site,path),site,path);
 };
 const record=(actor,fixture,site,path)=>{
  prune();need(intents.size<CAP,'SAVE_PROBE_BUSY');
  const id=random();
  intents.set(id,{phase:'issued',exp:now()+TTL,subject:actor.subject,sha256:fixture.sha256,size:fixture.size_bytes,site,path,filename:fixture.filename??filename});
  return {status:packageDownload?'AUTHENTICATED_STAGING_PACKAGE_SAVE_READY':readStagingCss?'AUTHENTICATED_CONCEPT4_CSS_SAVE_READY':'AUTHENTICATED_SYNTHETIC_SAVE_READY',open_url:origin+SAVE_PREFIX+id,filename:fixture.filename,
   size_bytes:fixture.size_bytes,sha256:fixture.sha256,...(packageDownload?{site}:{}),...(path?{path}:{}),website_changed:false};
 };
 async function serve(req,res){
  const rawPath=(req.url??'').split('?')[0];
  if(!rawPath.startsWith(SAVE_PREFIX)&&rawPath!==CALLBACK)return false;
  const url=new URL(req.url,origin);
  if(url.origin!==origin||rawPath!==url.pathname){send(res,404);return true;}
  const states=url.searchParams.getAll('state');
  if(url.pathname===CALLBACK&&!states.some(v=>v.startsWith(SAVE_STATE_PREFIX)))return false;
  prune();
  if(url.pathname===CALLBACK){
   const state=states[0], ids=url.searchParams.getAll('code'), code=ids[0];
   if(req.method!=='GET'||states.length!==1||!idPattern.test(state.slice(SAVE_STATE_PREFIX.length))||
     !state.startsWith(SAVE_STATE_PREFIX)||ids.length!==1||!code||code.length>2048||url.searchParams.has('error')){deny(res);return true;}
   const id=flows.get(state),item=intents.get(id),secret=getCookie(req,flowCookie);
   if(!item||item.phase!=='login'||!secret||digest(secret)!==item.browser){deny(res);return true;}
   // Consume the callback synchronously before the external exchange.
   flows.delete(state);item.phase='checking';
   let subject;
   try{subject=await resolveGithubSubject(code,item.verifier);}catch{}
   delete item.verifier;delete item.browser;delete item.state;
   if(subject!==owner||subject!==item.subject||item.exp<=now()){remove(id,item);deny(res);return true;}
   const clearFlow=cookie(flowCookie,'',0,'Lax');
   issueBrowserGrant(res,id,item,Infinity,reuseBrowserSession&&!item.archive?[clearFlow,makeSession(subject)]:[clearFlow]);return true;
  }
  // Allow only the exact path and regular ChatGPT source marker on the first GET.
  const match=/^([A-Za-z0-9_-]{43})(?:\/(login|download))?$/.exec(url.pathname.slice(SAVE_PREFIX.length));
  if(!match||((url.search!=='')&&!(req.method==='GET'&&!match[2]&&url.search==='?utm_source=chatgpt.com'))){send(res,404);return true;}
  const [,id,action]=match,item=intents.get(id);
  if(!item){deny(res);return true;}
  const getGrant=()=>{const v=getCookie(req,grantCookie);return v&&digest(v)===item.grant&&item.subject===owner;};
  if(!action&&req.method==='GET'){
   if(item.phase==='issued')form(res,SAVE_PREFIX+id+'/login',item.archive?'Afgeschermde ZIP-download':'Afgeschermde proefdownload',!item.archive&&activeSession(req)?'Doorgaan met bestaande sessie':'Doorgaan met GitHub',Boolean(item.archive));
   else if(item.phase==='ready'&&getGrant())form(res,SAVE_PREFIX+id+'/download',item.archive?'Ingelogd voor ZIP-download':'Ingelogd voor proefdownload',item.archive?'Download ZIP':'Download proefbestand',Boolean(item.archive));
   else deny(res);
   return true;
  }
  if(req.method!=='POST'||req.headers.origin!==origin||!action){deny(res);return true;}
  if(action==='login'&&item.phase==='issued'){
   const verified=item.archive?null:activeSession(req);
   if(verified&&verified.subject===item.subject){
    verified.uses--;
    issueBrowserGrant(res,id,item,verified.exp);return true;
   }
   const state=SAVE_STATE_PREFIX+random(),secret=random(),verifier=random();
   item.phase='login';item.state=state;item.browser=digest(secret);item.verifier=verifier;
   flows.set(state,id);
   const target=new URL('https://github.com/login/oauth/authorize');
   target.search=new URLSearchParams({client_id:githubClientId,redirect_uri:origin+CALLBACK,scope:'read:user',state,
    code_challenge:digest(verifier),code_challenge_method:'S256',allow_signup:'false'});
   send(res,303,'',{Location:target.href,'Set-Cookie':cookie(flowCookie,secret,300,'Lax')});return true;
  }
  if(action==='download'&&item.phase==='ready'&&getGrant()){
   if(item.archive){
    const discard=()=>Promise.resolve().then(()=>verifiedArchive.discard?.(item.archive,owner)).catch(()=>{});
    // Consume this browser grant before any async I/O. An interrupted stream
    // can restart once, with a new owner login and the same original expiry.
    item.phase='downloading';delete item.grant;
    const extra={'Set-Cookie':cookie(grantCookie,'',0,'Lax')};
    let stream;
    try{
     const opened=await verifiedArchive.open(item.archive,owner);
     stream=opened?.stream;
     need(item.exp>now()&&opened?.subject===owner&&opened.size_bytes===item.size&&opened.sha256===item.sha256&&stream?.pipe,'ARCHIVE_RECEIPT_CHANGED');
    }catch{remove(id,item);stream?.destroy();await discard();send(res,409,'De privé-ZIP is verlopen of gewijzigd.',extra);return true;}
    res.writeHead(200,{...headers,...extra,'Content-Type':'application/zip','Content-Length':item.size,
     'Content-Disposition':'attachment; filename="'+item.filename+'"'});
    try{await pipeline(stream,res);remove(id,item);await discard();}
    catch{
     if(!item.retryUsed&&item.archiveExp>now()&&intents.get(id)===item){
      item.retryUsed=true;item.phase='issued';item.exp=item.archiveExp;
     }else{remove(id,item);await discard();}
     res.destroy();
    }
    return true;
   }
   remove(id,item);
   let bytes;
   if(readStagingCss||packageDownload){
    try {
     const file=await readChecked(item.site,item.path);
     need(item.exp>now()&&file.sha256===item.sha256&&file.size_bytes===item.size&&file.filename===item.filename,'STAGING_SAVE_FILE_CHANGED');
     bytes=file.bytes;
    } catch {send(res,409,'Opnieuw voorbereiden: het testbestand kon niet ongewijzigd worden bevestigd.',{'Set-Cookie':cookie(grantCookie,'',0,'Lax')});return true;}
   } else bytes=Buffer.from(fixed({subject:owner,scopes:new Set(['hosting:read'])})[privateProbeContent].resource.blob,'base64');
   send(res,200,bytes,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="'+item.filename+'"',
    'Set-Cookie':cookie(grantCookie,'',0,'Lax')});
   return true;
  }
  deny(res);return true;
 }
 return {issue,serve,...(verifiedArchive?{issueArchive}:{})};
}
