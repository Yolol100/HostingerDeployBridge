import {createHash,createPrivateKey,createPublicKey,randomBytes,timingSafeEqual} from 'node:crypto';
import mysql from 'mysql2/promise';
import Provider, {errors as oidcErrors, interactionPolicy} from 'oidc-provider';
import {MysqlOAuthAdapter,initializeOAuthStorage} from './mysql-oauth-adapter.mjs';

const enc=s=>Buffer.from(s,'utf8');
const b64url=b=>b.toString('base64url');
const hash=s=>createHash('sha256').update(s).digest('hex');
const now=()=>Math.floor(Date.now()/1000);
const MAX_FORM=16*1024;
const GITHUB_AUTHORIZE='https://github.com/login/oauth/authorize';
const GITHUB_TOKEN='https://github.com/login/oauth/access_token';
const GITHUB_USER='https://api.github.com/user';
const CLIENT_ID='chatgpt-hostinger-manager-plus';
const CHATGPT_CALLBACK='https://chatgpt.com/connector_platform_oauth_redirect';
const ALLOWED_SCOPES=new Set(['hosting:read','hosting:stage','offline_access']);

// Log only fixed categories, never exception messages, URLs, cookies, credentials or request data.
const SAFE_ERROR_CODES=new Set(['ER_BAD_FIELD_ERROR','ER_NO_SUCH_TABLE','ER_ACCESS_DENIED_ERROR','ER_DBACCESS_DENIED_ERROR','ER_LOCK_DEADLOCK','ER_LOCK_WAIT_TIMEOUT','ER_DUP_ENTRY','ER_DATA_TOO_LONG','ER_TRUNCATED_WRONG_VALUE','ER_PARSE_ERROR','ER_BAD_NULL_ERROR','PROTOCOL_CONNECTION_LOST','ECONNREFUSED','ECONNRESET','ETIMEDOUT','ENOTFOUND','EAI_AGAIN','UND_ERR_CONNECT_TIMEOUT','UND_ERR_HEADERS_TIMEOUT','UND_ERR_SOCKET','CERT_HAS_EXPIRED','UNABLE_TO_VERIFY_LEAF_SIGNATURE','GITHUB_REQUEST_FAILED','UNAPPROVED_RESOURCE','UNAPPROVED_SCOPE','INVALID_LOGIN_INTERACTION','FORM_TOO_LARGE']);
const INACTIVE_INTERACTION_CATEGORIES=new Set(['MISSING_INTERACTION_COOKIE','MISSING_INTERACTION_SESSION','MISSING_SESSION']);
const INTERACTION_LOOKUP_PHASES=new Set(['interaction_session','github_start_session','github_finish_session']);
function safeOAuthCategory(error){
 const messages=new Map([
  ['interaction session id cookie not found','MISSING_INTERACTION_COOKIE'],
  ['interaction session not found','MISSING_INTERACTION_SESSION'],
  ['session not found','MISSING_SESSION'],
  ['session principal changed','SESSION_PRINCIPAL_CHANGED'],
 ]);
 for(const value of [error?.error_description,error?.message])if(messages.has(value))return messages.get(value);
 for(const value of [error?.code,error?.cause?.code,error?.message])if(SAFE_ERROR_CODES.has(value))return value;
 if(error?.name==='SessionNotFound')return 'SESSION_NOT_FOUND';
 if(error?.name==='TimeoutError'||error?.name==='AbortError')return 'UPSTREAM_TIMEOUT';
 if(error?.name==='TypeError')return 'TYPE_ERROR';
 return 'UNCLASSIFIED';
}

function escapeHtml(value){return String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function page(title,body){return `<!doctype html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px system-ui,sans-serif;background:#f3f5f7;color:#17212b;margin:0;padding:32px}.card{max-width:520px;margin:8vh auto;background:white;padding:28px;border-radius:14px;box-shadow:0 12px 40px #192a3818}h1{font-size:23px;margin-top:0}p,li{line-height:1.55}.button{display:inline-block;background:#111827;color:white;padding:12px 18px;border:0;border-radius:8px;font:inherit;text-decoration:none;cursor:pointer}.secondary{background:#e8edf2;color:#17212b;margin-left:8px}.muted{color:#5d6872;font-size:14px}</style></head><body><main class="card"><h1>${escapeHtml(title)}</h1>${body}</main></body></html>`;}
function html(res,status,title,body,{referrerPolicy='no-referrer',consentForm=false}={}){const value=page(title,body);res.writeHead(status,{'Content-Type':'text/html; charset=utf-8','Content-Length':Buffer.byteLength(value),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':referrerPolicy,'Content-Security-Policy':`default-src 'none'; form-action 'self'${consentForm?' '+CHATGPT_CALLBACK:''}; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`});res.end(value);}
function respondError(res,status,code){const value=JSON.stringify({error:code});res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Content-Length':Buffer.byteLength(value),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(value);}
async function readForm(req){let size=0;const chunks=[];for await(const chunk of req){size+=chunk.length;if(size>MAX_FORM)throw Error('FORM_TOO_LARGE');chunks.push(chunk);}return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));}
export function oauthConfig(env,publicUrl){
 const allowed=JSON.parse(env.HMP_ALLOWED_GITHUB_IDS??'[]');
 if(!Array.isArray(allowed)||allowed.length<1||allowed.length>20||allowed.some(v=>!(/^[0-9]{1,20}$/.test(String(v)))))throw Error('INVALID_GITHUB_ALLOWLIST');
 if(!env.HMP_OAUTH_GITHUB_CLIENT_ID||!env.HMP_OAUTH_GITHUB_CLIENT_SECRET)throw Error('GITHUB_OAUTH_CONFIG_REQUIRED');
 if(!env.HMP_OAUTH_COOKIE_KEY||Buffer.byteLength(env.HMP_OAUTH_COOKIE_KEY)<32)throw Error('OAUTH_COOKIE_KEY_REQUIRED');
 let key;try{key=JSON.parse(env.HMP_OAUTH_SIGNING_PRIVATE_JWK);}catch{throw Error('OAUTH_SIGNING_KEY_REQUIRED');}
 if(!key||key.kty!=='RSA'||!key.d||!key.n||!key.e)throw Error('INVALID_OAUTH_SIGNING_KEY');
 const privateKey=createPrivateKey({key,format:'jwk'});if(privateKey.asymmetricKeyDetails?.modulusLength<2048)throw Error('WEAK_OAUTH_SIGNING_KEY');
 const kid=String(key.kid??'hmp-2026-01');if(!/^[A-Za-z0-9_-]{1,64}$/.test(kid))throw Error('INVALID_OAUTH_KEY_ID');
 const signing={...key,kid,alg:'RS256',use:'sig'};
 const publicJwk={...createPublicKey(privateKey).export({format:'jwk'}),kid,alg:'RS256',use:'sig'};
 const resource=new URL('/mcp',publicUrl).href;
 return {allowedGithubIds:new Set(allowed.map(String)),clientId:env.HMP_OAUTH_GITHUB_CLIENT_ID,clientSecret:env.HMP_OAUTH_GITHUB_CLIENT_SECRET,cookieKey:env.HMP_OAUTH_COOKIE_KEY,githubCallback:new URL('/oauth/github/callback',publicUrl).href,issuer:publicUrl,resource,signing,publicJwk};
}
function createPool(env){
 const host=env.DB_HOST==='localhost'?'127.0.0.1':env.DB_HOST;
 if(!host||!env.DB_NAME||!env.DB_USER||!env.DB_PASSWORD)throw Error('OAUTH_DATABASE_REQUIRED');
 return mysql.createPool({host,port:Number(env.DB_PORT??3306),database:env.DB_NAME,user:env.DB_USER,password:env.DB_PASSWORD,connectionLimit:5,waitForConnections:true,queueLimit:20,charset:'utf8mb4',enableKeepAlive:true,ssl:undefined});
}
function checkProviderRequest(details,resource){
 const params=details?.params??{};
 if(params.resource!==resource)throw Error('UNAPPROVED_RESOURCE');
 const scopes=String(params.scope??'').split(/\s+/).filter(Boolean);
 if(!scopes.includes('hosting:read')||scopes.some(s=>!ALLOWED_SCOPES.has(s)))throw Error('UNAPPROVED_SCOPE');
 return scopes;
}
async function githubFetch(url,options,fetchFn){
 const response=await fetchFn(url,{...options,redirect:'error',signal:AbortSignal.timeout(10000)});
 if(!response.ok)throw Error('GITHUB_REQUEST_FAILED');
 return response;
}

export function createDownloadGithubSubjectResolver({clientId,clientSecret,githubCallback,allowedGithubIds},fetchFn=fetch){
 return async(code,verifier)=>{
  const tokenRes=await githubFetch(GITHUB_TOKEN,{method:'POST',headers:{Accept:'application/json','Content-Type':'application/json'},
   body:JSON.stringify({client_id:clientId,client_secret:clientSecret,code,code_verifier:verifier,redirect_uri:githubCallback})},fetchFn);
  const token=await tokenRes.json();if(typeof token.access_token!=='string'||!token.access_token||token.access_token.length>4096)return null;
  const userRes=await githubFetch(GITHUB_USER,{headers:{Accept:'application/vnd.github+json',Authorization:`Bearer ${token.access_token}`,'X-GitHub-Api-Version':'2022-11-28','User-Agent':'Hostinger-Manager-Plus'}},fetchFn);
  const user=await userRes.json();const id=String(user.id);
  return Number.isSafeInteger(user.id)&&allowedGithubIds.has(id)?id:null;
 };
}

export async function createOAuthIssuer({env=process.env,publicUrl,providerFactory,poolFactory=createPool,fetchFn=fetch,diagnostic=message=>console.warn(message)}={}){
 const config=oauthConfig(env,publicUrl);
 const pool=poolFactory(env);await initializeOAuthStorage(pool);
 const Adapter=model=>new MysqlOAuthAdapter(pool,model);
 const hasRenewalConsent=(ctx,source)=>{
  const grant=ctx.oidc.entities.Grant;
  return source.resourceIndicators.has(config.resource)
   && source.scopes.has('hosting:read')
   && grant?.clientId===CLIENT_ID && grant.accountId===source.accountId
   && config.allowedGithubIds.has(source.accountId)
   && grant.getOIDCScopeFiltered(['offline_access'])==='offline_access';
 };
 // ChatGPT can silently reuse a legacy browser grant. Give that exact client
 // and resource a fresh choice once per authorization, not once per tool call.
 const policy=interactionPolicy.base();
 policy.get('consent').checks.add(new interactionPolicy.Check('hmp_renewal_choice','Confirm whether ChatGPT may stay connected',ctx=>{
  const {oidc}=ctx;
  if(oidc.client?.clientId!==CLIENT_ID||oidc.params.resource!==config.resource||oidc.result?.consent?.grantId)return false;
  const grant=oidc.grant;
  return Boolean(grant&&grant.getOIDCScopeFiltered(['offline_access'])!=='offline_access');
 }));
 const options={
  adapter:Adapter,
  jwks:{keys:[config.signing]},
  // Keep the signed interaction cookie on the shared OAuth path, including GitHub start/callback.
  // oidc-provider still scopes its separate resume cookie to the exact authorization resume URL.
  cookies:{keys:[config.cookieKey],short:{path:'/oauth',httpOnly:true,sameSite:'lax',secure:true}},
  scopes:['hosting:read','hosting:stage','offline_access'],
  ttl:{Interaction:600,Session:43200,Grant:2592000,AccessToken:3600,RefreshToken:2592000,AuthorizationCode:300},
  claims:{openid:['sub']},
  grantTypes:['authorization_code','refresh_token'],
  responseTypes:['code'],
  pkce:{required:()=>true,methods:['S256']},
  interactions:{policy,url:(_ctx,interaction)=>`/oauth/interaction/${encodeURIComponent(interaction.uid)}`},
  findAccount:async(_ctx,sub)=>({accountId:String(sub),claims:async()=>({sub:String(sub)})}),
  clients:[{client_id:CLIENT_ID,client_name:'ChatGPT Hostinger Manager',redirect_uris:[CHATGPT_CALLBACK],response_types:['code'],grant_types:['authorization_code','refresh_token'],token_endpoint_auth_method:'none',scope:'hosting:read hosting:stage offline_access'}],
  features:{
   devInteractions:{enabled:false},
   registration:{enabled:false},
   revocation:{enabled:true},
   resourceIndicators:{enabled:true,defaultResource:async(_ctx,_client,oneOf)=>oneOf?.length===1?oneOf[0]:undefined,getResourceServerInfo:async(_ctx,indicator)=>{
    if(indicator!==config.resource)throw new Error('UNAPPROVED_RESOURCE');
    return {scope:'hosting:read hosting:stage',audience:config.resource,accessTokenTTL:3600,accessTokenFormat:'jwt',jwt:{sign:{alg:'RS256'}}};
   }},
  },
  expiresWithSession:async(ctx,source)=>!hasRenewalConsent(ctx,source),
  issueRefreshToken:async(ctx,client,source)=>client.clientId===CLIENT_ID&&client.grantTypeAllowed('refresh_token')&&hasRenewalConsent(ctx,source),
  rotateRefreshToken:true,
  routes:{authorization:'/authorize',token:'/token',jwks:'/jwks',registration:'/register',revocation:'/revoke'},
 };
 const provider=providerFactory?providerFactory(config,options):new Provider(config.issuer,options);
 provider.proxy=true;
 provider.on('grant.success',ctx=>{
  const type=ctx.oidc.params.grant_type;
  if(type!=='authorization_code'&&type!=='refresh_token')return;
  const issued=typeof ctx.body?.refresh_token==='string';
  try{diagnostic('HMP_OAUTH_GRANT type='+type+' refresh_issued='+(issued?'yes':'no'));}catch{}
 });
 // Redirects and errors can both return HTTP 303. Record only the outcome, never state or location.
 provider.on('authorization.success',(_ctx,out)=>{
  if(typeof out?.code==='string'){try{diagnostic('HMP_OAUTH_CALLBACK outcome=code_issued');}catch{}}
 });
 provider.on('authorization.error',()=>{
  try{diagnostic('HMP_OAUTH_CALLBACK outcome=authorization_error');}catch{}
 });
 const oidcCallback=provider.callback();
 async function finishLogin(req,res,uid,accountId,mark){
  mark('github_finish_session');
  const details=await provider.interactionDetails(req,res);
  if(details.uid!==uid||details.prompt?.name!=='login')throw Error('INVALID_LOGIN_INTERACTION');
  checkProviderRequest(details,config.resource);
  mark('github_finish_login');
  await provider.interactionFinished(req,res,{login:{accountId:String(accountId),remember:true,ts:now()}},{mergeWithLastSubmission:true});
 }
 async function githubStart(req,res,url,mark){
  if(req.method!=='GET')return respondError(res,405,'METHOD_NOT_ALLOWED');
  const uid=url.searchParams.get('uid');if(!uid||!/^[A-Za-z0-9_-]{10,100}$/.test(uid))return respondError(res,400,'INVALID_INTERACTION');
  mark('github_start_session');
  const details=await provider.interactionDetails(req,res);
  if(details.uid!==uid||details.prompt?.name!=='login')return respondError(res,400,'INVALID_LOGIN_INTERACTION');
  checkProviderRequest(details,config.resource);
  mark('github_start_state_store');
  const state=b64url(randomBytes(32)),expiry=now()+600;
  await pool.execute('INSERT INTO hmp_oauth_github_states(state_hash,interaction_uid,expires_at) VALUES(?,?,?)',[hash(state),uid,expiry]);
  const target=new URL(GITHUB_AUTHORIZE);target.searchParams.set('client_id',config.clientId);target.searchParams.set('redirect_uri',config.githubCallback);target.searchParams.set('scope','read:user');target.searchParams.set('state',state);
  res.writeHead(302,{Location:target.href,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end();
 }
 async function githubCallback(req,res,url,mark){
  if(req.method!=='GET')return respondError(res,405,'METHOD_NOT_ALLOWED');
  const code=url.searchParams.get('code'),state=url.searchParams.get('state');
  if(!code||code.length>2048||!state||!/^[A-Za-z0-9_-]{40,100}$/.test(state))return respondError(res,400,'INVALID_GITHUB_CALLBACK');
  mark('github_callback_state_read');
  const conn=await pool.getConnection();let flow;
  try{await conn.beginTransaction();const [rows]=await conn.execute('SELECT interaction_uid,expires_at FROM hmp_oauth_github_states WHERE state_hash=? FOR UPDATE',[hash(state)]);flow=rows[0];if(flow)await conn.execute('DELETE FROM hmp_oauth_github_states WHERE state_hash=?',[hash(state)]);await conn.commit();}catch(e){await conn.rollback();throw e;}finally{conn.release();}
  if(!flow||Number(flow.expires_at)<=now())return respondError(res,400,'EXPIRED_LOGIN_STATE');
  mark('github_token_exchange');
  const tokenRes=await githubFetch(GITHUB_TOKEN,{method:'POST',headers:{Accept:'application/json','Content-Type':'application/json'},body:JSON.stringify({client_id:config.clientId,client_secret:config.clientSecret,code,redirect_uri:config.githubCallback})},fetchFn);
  const tokenJson=await tokenRes.json();if(typeof tokenJson.access_token!=='string'||!tokenJson.access_token)return respondError(res,401,'GITHUB_LOGIN_FAILED');
  mark('github_user_fetch');
  const userRes=await githubFetch(GITHUB_USER,{headers:{Accept:'application/vnd.github+json',Authorization:`Bearer ${tokenJson.access_token}`,'X-GitHub-Api-Version':'2022-11-28','User-Agent':'Hostinger-Manager-Plus'}},fetchFn);
  const user=await userRes.json();if(!Number.isSafeInteger(user.id)||!config.allowedGithubIds.has(String(user.id)))return respondError(res,403,'GITHUB_ACCOUNT_NOT_ALLOWED');
  await finishLogin(req,res,flow.interaction_uid,String(user.id),mark);
 }
 async function interaction(req,res,url,mark){
  const uid=decodeURIComponent(url.pathname.slice('/oauth/interaction/'.length));
  if(!/^[A-Za-z0-9_-]{10,100}$/.test(uid))return respondError(res,400,'INVALID_INTERACTION');
  const details=await provider.interactionDetails(req,res);
  if(details.uid!==uid)return respondError(res,400,'INVALID_INTERACTION');
  mark('interaction_scope');
  const requested=checkProviderRequest(details,config.resource);
  if(req.method==='GET'){
   if(details.prompt?.name==='login')return html(res,200,'Meld je aan bij Hostinger',`<p>Log in met je goedgekeurde GitHub-account om de Hostinger-app te koppelen.</p><a class="button" rel="noreferrer" href="/oauth/github/start?uid=${encodeURIComponent(uid)}">Doorgaan met GitHub</a><p class="muted">Alleen de toegestane account-ID kan toegang krijgen.</p>`);
   if(details.prompt?.name!=='consent'||!details.session?.accountId)return respondError(res,400,'UNSUPPORTED_INTERACTION');
   mark('consent_csrf_store');
   const csrf=b64url(randomBytes(32));await pool.execute('INSERT INTO hmp_oauth_interaction_csrf(interaction_uid,token_hash,expires_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE token_hash=VALUES(token_hash),expires_at=VALUES(expires_at)',[uid,hash(csrf),now()+600]);
   const labels={ 'hosting:read':'Websites en hostinginformatie lezen','hosting:stage':'Voorbereiden van goedgekeurde staging-bestandswijzigingen','offline_access':'Toegang behouden met vernieuwde tokens' };
   const list=requested.map(s=>`<li>${escapeHtml(labels[s])}</li>`).join('');
   const consentButtons=requested.includes('offline_access')
    ? '<button class="button" name="decision" value="approve">Toestaan en verbonden blijven</button>'
    : '<button class="button" name="decision" value="approve_persistent">Toestaan en verbonden blijven</button><button class="button secondary" name="decision" value="approve">Alleen deze sessie toestaan</button>';
   // Chromium checks form-action on the 303 chain back to the pinned OAuth callback.
   // The form itself still POSTs here and origin/CSRF/PKCE remain required.
   return html(res,200,'Toegang voor ChatGPT toestaan',`<p>ChatGPT vraagt toestemming voor:</p><ul>${list}</ul><p>Met ‘verbonden blijven’ kan ChatGPT toegang automatisch vernieuwen, zonder extra rechten op je hosting. Je kunt de koppeling intrekken.</p><p class="muted">Bestandswijzigingen blijven per actie afgeschermd en vereisen expliciete goedkeuring.</p><form method="post"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">${consentButtons}<button class="button secondary" name="decision" value="deny">Weigeren</button></form>`,{referrerPolicy:'same-origin',consentForm:true});
  }
  if(req.method!=='POST')return respondError(res,405,'METHOD_NOT_ALLOWED');
  const origin=req.headers.origin;if(origin&&origin!==config.issuer)return respondError(res,403,'INVALID_ORIGIN');
  mark('consent_form_read');
  const form=await readForm(req);const csrf=form.get('csrf')??'';const decision=form.get('decision');
  mark('consent_csrf_read');
  const conn=await pool.getConnection();let saved;
  try{await conn.beginTransaction();const [rows]=await conn.execute('SELECT token_hash,expires_at FROM hmp_oauth_interaction_csrf WHERE interaction_uid=? FOR UPDATE',[uid]);saved=rows[0];if(saved)await conn.execute('DELETE FROM hmp_oauth_interaction_csrf WHERE interaction_uid=?',[uid]);await conn.commit();}catch(e){await conn.rollback();throw e;}finally{conn.release();}
  mark('consent_csrf_check');
  if(!saved||Number(saved.expires_at)<=now()||csrf.length>100||!timingSafeEqual(Buffer.from(hash(csrf)),Buffer.from(saved.token_hash)))return respondError(res,403,'INVALID_CSRF');
  mark('consent_finish');
  if(decision==='deny')return provider.interactionFinished(req,res,{error:'access_denied',error_description:'De gebruiker heeft toegang geweigerd.'},{mergeWithLastSubmission:true});
  if(!['approve','approve_persistent'].includes(decision)||details.prompt?.name!=='consent')return respondError(res,400,'INVALID_DECISION');
  mark('consent_grant');
  const grant=new provider.Grant({accountId:details.session.accountId,clientId:details.params.client_id});
  if(requested.length)grant.addOIDCScope(requested.join(' '));
  if(decision==='approve_persistent')grant.addOIDCScope('offline_access');
  const resourceScopes=requested.filter(s=>s.startsWith('hosting:')).join(' ');if(resourceScopes)grant.addResourceScope(config.resource,resourceScopes);
  const grantId=await grant.save();
  mark('consent_finish');
  return provider.interactionFinished(req,res,{consent:{grantId}},{mergeWithLastSubmission:true});
 }
 async function handle(req,res){
  // Hostinger terminates TLS before Node. The outer MCP server has already
  // checked the exact Host header, so canonicalize proxy metadata here.
  req.headers.host=new URL(config.issuer).host;
  req.headers['x-forwarded-host']=new URL(config.issuer).host;
  req.headers['x-forwarded-proto']='https';
  let phase='oauth_route';
  const mark=value=>{phase=value;};
  try{
   const url=new URL(req.url,config.issuer);
   // This service is OAuth-only: the registered client and consent handler
   // intentionally reject OIDC scopes. Publish the actual client contract.
   if(url.pathname==='/.well-known/oauth-authorization-server'&&req.method==='GET'){
    const metadata={issuer:config.issuer,authorization_endpoint:config.issuer+'/authorize',token_endpoint:config.issuer+'/token',jwks_uri:config.issuer+'/jwks',scopes_supported:[...ALLOWED_SCOPES],response_types_supported:['code'],grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['none'],code_challenge_methods_supported:['S256'],authorization_response_iss_parameter_supported:true};
    const value=JSON.stringify(metadata);res.writeHead(200,{'Content-Type':'application/json; charset=utf-8','Content-Length':Buffer.byteLength(value),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});return res.end(value);
   }
   if(url.pathname==='/.well-known/openid-configuration')return respondError(res,404,'OIDC_NOT_SUPPORTED');
   if(url.pathname==='/oauth/github/start'){mark('github_start');return await githubStart(req,res,url,mark);}
   if(url.pathname==='/oauth/github/callback'){mark('github_callback');return await githubCallback(req,res,url,mark);}
   if(url.pathname.startsWith('/oauth/interaction/')){mark('interaction_session');return await interaction(req,res,url,mark);}
   mark('provider_protocol');
   await oidcCallback(req,res);
  }catch(error){
   const category=safeOAuthCategory(error);
   try{diagnostic('HMP_OAUTH_FAILURE phase='+phase+' category='+category);}catch{}
   // Expiry, stale tabs and missing browser cookies are invalid flows, not server failures.
   // Do not start a replacement authorize request here: ChatGPT owns fresh state and PKCE.
   if(!res.headersSent&&error instanceof oidcErrors.SessionNotFound&&INTERACTION_LOOKUP_PHASES.has(phase)&&INACTIVE_INTERACTION_CATEGORIES.has(category)){
    return html(res,400,'Aanmeldsessie niet meer actief','<p>Ga terug naar ChatGPT en kies opnieuw Verbinden voor Hosting Manager Plus. Gebruik het oude aanmeldtabblad niet opnieuw.</p>');
   }
   throw error;
  }
 }
 return {handle,provider,pool,config,async close(){await pool.end();}};
}

export const OAUTH_CLIENT_ID=CLIENT_ID;
