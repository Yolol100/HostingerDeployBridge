import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import http from 'node:http';
import Provider from 'oidc-provider';
import {createOAuthIssuer,oauthConfig,OAUTH_CLIENT_ID} from '../src/oauth-issuer.mjs';
import {configure,createServer} from '../src/server.mjs';
import {createVerifier} from '../src/security.mjs';

const ORIGIN='https://ambient-red-salmon-75.hostingersite.com';
const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const env={HMP_OAUTH_GITHUB_CLIENT_ID:'synthetic-client-id',HMP_OAUTH_GITHUB_CLIENT_SECRET:'synthetic-client-secret',HMP_ALLOWED_GITHUB_IDS:'[123456]',HMP_OAUTH_COOKIE_KEY:'x'.repeat(48),HMP_OAUTH_SIGNING_PRIVATE_JWK:JSON.stringify({...privateKey.export({format:'jwk'}),kid:'fixture-key'}),DB_HOST:'127.0.0.1',DB_PORT:'3306',DB_NAME:'fixture',DB_USER:'fixture',DB_PASSWORD:'synthetic'};

test('Hostinger OAuth config fixes the ChatGPT resource and GitHub callback to Red',()=>{
 const c=oauthConfig(env,ORIGIN);
 assert.equal(c.issuer,ORIGIN);
 assert.equal(c.resource,ORIGIN+'/mcp');
 assert.equal(c.githubCallback,ORIGIN+'/oauth/github/callback');
 assert.deepEqual([...c.allowedGithubIds],['123456']);
 assert.equal(c.publicJwk.kid,'fixture-key');
});

test('Hostinger OAuth config fails closed for missing login, allowlist, weak key, or cookie secret',()=>{
 for(const change of [
  {HMP_OAUTH_GITHUB_CLIENT_SECRET:''},
  {HMP_ALLOWED_GITHUB_IDS:'[]'},
  {HMP_OAUTH_COOKIE_KEY:'short'},
  {HMP_OAUTH_SIGNING_PRIVATE_JWK:JSON.stringify({kty:'RSA',n:'abc',e:'AQAB'})},
 ])assert.throws(()=>oauthConfig({...env,...change},ORIGIN));
});

test('attachment source probe is only available on the single-owner app with downloads disabled',()=>{
 const name='hmp-origin-probe-75f4b8a0b1d3ac702e5aa101.css';
 const setup={...env,HMP_PUBLIC_URL:ORIGIN,HMP_AUTH_MODE:'hostinger-oauth',HMP_HOSTINGER_API_TOKEN:'x'.repeat(48),HMP_ALLOWED_ORDERS:'[1]',HMP_ATTACHMENT_SOURCE_PROBE_NAME:name};
 assert.equal(configure(setup).ready,true);
 for(const change of [{HMP_ALLOWED_GITHUB_IDS:'[123456,123457]'},{HMP_ATTACHMENT_SOURCE_PROBE_NAME:'other.css'},{HMP_ATTACHMENT_SOURCE_PROBE_NAME:name+'\n'},{HMP_FILE_DOWNLOAD_HOSTS:'["files.oaiusercontent.com"]'}]){
  assert.throws(()=>configure({...setup,...change}),{code:'INVALID_ATTACHMENT_SOURCE_PROBE_CONFIG'});
 }
});

class TestAdapter{
 static store=new Map();
 constructor(model){this.model=model;}
 key(id){return `${this.model}:${id}`;}
 async upsert(id,payload,expiresIn){TestAdapter.store.set(this.key(id),structuredClone(payload));}
 async find(id){return structuredClone(TestAdapter.store.get(this.key(id)));}
 async findByUid(uid){for(const [key,payload] of TestAdapter.store)if(key.startsWith('Session:')&&payload.uid===uid)return structuredClone(payload);}
 async findByUserCode(code){for(const [key,payload] of TestAdapter.store)if(key.startsWith(this.model+':')&&payload.userCode===code)return structuredClone(payload);}
 async consume(id){const p=TestAdapter.store.get(this.key(id));if(p)p.consumed=Math.floor(Date.now()/1000);}
 async destroy(id){TestAdapter.store.delete(this.key(id));}
 async revokeByGrantId(grantId){for(const [key,payload] of TestAdapter.store)if(payload.grantId===grantId)TestAdapter.store.delete(key);}
}
function poolFactory(){return {execute:async()=>[[],[]],getConnection:async()=>{throw Error('not used')},end:async()=>{}};}
function request(url){return new Promise((resolve,reject)=>http.get(url,res=>{let s='';res.setEncoding('utf8');res.on('data',x=>s+=x);res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:s}));}).on('error',reject));}

function statefulPoolFactory(){
 const states=new Map(),csrf=new Map();
 const pool={
  async execute(sql,args=[]){
   if(sql.startsWith('CREATE TABLE'))return [[],[]];
   if(sql.includes('INSERT INTO hmp_oauth_github_states')){states.set(args[0],{interaction_uid:args[1],expires_at:args[2]});return [{affectedRows:1},[]];}
   if(sql.includes('INSERT INTO hmp_oauth_interaction_csrf')){csrf.set(args[0],{token_hash:args[1],expires_at:args[2]});return [{affectedRows:1},[]];}
   throw Error('Unexpected SQL in fixture: '+sql);
  },
  async getConnection(){return {
   async beginTransaction(){},async commit(){},async rollback(){},release(){},
   async execute(sql,args=[]){
    if(sql.includes('SELECT interaction_uid,expires_at'))return [[states.get(args[0])].filter(Boolean),[]];
    if(sql.includes('DELETE FROM hmp_oauth_github_states')){states.delete(args[0]);return [{affectedRows:1},[]];}
    if(sql.includes('SELECT token_hash,expires_at'))return [[csrf.get(args[0])].filter(Boolean),[]];
    if(sql.includes('DELETE FROM hmp_oauth_interaction_csrf')){csrf.delete(args[0]);return [{affectedRows:1},[]];}
    throw Error('Unexpected transaction SQL in fixture: '+sql);
   }
  };},
  async end(){},
 };
 return pool;
}
function postRequest(url,headers,body){return new Promise((resolve,reject)=>{const u=new URL(url);const r=http.request(u,{method:'POST',headers:{Host:new URL(ORIGIN).host,...requestHeaders(u,headers)}},res=>{let s='';res.setEncoding('utf8');res.on('data',x=>s+=x);res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:s}));});r.on('error',reject);r.end(body);});}
function getRequest(url,headers={}){return new Promise((resolve,reject)=>{const u=new URL(url);const r=http.request(u,{method:'GET',headers:{Host:new URL(ORIGIN).host,...requestHeaders(u,headers)}},res=>{let s='';res.setEncoding('utf8');res.on('data',x=>s+=x);res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:s}));});r.on('error',reject);r.end();});}
function updateCookies(jar,setCookie){
 for(const line of setCookie??[]){
  const [pair,...attributes]=line.split(';').map(x=>x.trim());const i=pair.indexOf('=');if(i<1)continue;
  const name=pair.slice(0,i),value=pair.slice(i+1),attrs=new Map(attributes.map(x=>{const at=x.indexOf('=');return at<0?[x.toLowerCase(),true]:[x.slice(0,at).toLowerCase(),x.slice(at+1)];}));
  const path=attrs.get('path')??'/',key=name+'\u0000'+path;
  if(!value||Number(attrs.get('max-age'))===0){jar.delete(key);continue;}
  jar.set(key,{name,value,path,attrs});
 }
}
function cookieHeader(jar,url){const path=new URL(url,ORIGIN).pathname;return [...jar.values()].filter(c=>path===c.path||path.startsWith(c.path.endsWith('/')?c.path:c.path+'/')).sort((a,b)=>b.path.length-a.path.length).map(c=>`${c.name}=${c.value}`).join('; ');}
function requestHeaders(url,headers){const {Cookie,...rest}=headers;return {...rest,...(Cookie instanceof Map?{Cookie:cookieHeader(Cookie,url)}:Cookie?{Cookie}:{})};}
function localPath(location,port){const u=new URL(location,ORIGIN);return `http://127.0.0.1:${port}${u.pathname}${u.search}`;}

test('OAuth issuer exposes standards metadata, PKCE S256, RFC 9207 issuer binding and a pinned public client',async t=>{
 TestAdapter.store.clear();
 const issuer=await createOAuthIssuer({env,publicUrl:ORIGIN,poolFactory,providerFactory:(c,options)=>new Provider(c.issuer,{...options,adapter:TestAdapter})});
 t.after(()=>issuer.close());
 const server=http.createServer((req,res)=>issuer.handle(req,res));server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));t.after(()=>new Promise(r=>server.close(r)));
 const result=await request(`http://127.0.0.1:${server.address().port}/.well-known/oauth-authorization-server`);
 assert.equal(result.status,200);const metadata=JSON.parse(result.body);
 assert.equal(metadata.issuer,ORIGIN);
 assert.equal(metadata.authorization_response_iss_parameter_supported,true);
 assert.deepEqual(metadata.code_challenge_methods_supported,['S256']);
 assert.equal(metadata.authorization_endpoint,ORIGIN+'/authorize');
 assert.equal(metadata.token_endpoint,ORIGIN+'/token');
 assert.equal(metadata.registration_endpoint,undefined);
 assert.equal(metadata.jwks_uri,ORIGIN+'/jwks');
 assert.equal(OAUTH_CLIENT_ID,'chatgpt-hostinger-manager-plus');
 assert.ok(metadata.scopes_supported.includes('hosting:read'));
 assert.ok(metadata.scopes_supported.includes('hosting:stage'));
 assert.deepEqual(metadata.scopes_supported.sort(),['hosting:read','hosting:stage','offline_access'].sort());
 assert.deepEqual(metadata.token_endpoint_auth_methods_supported,['none']);
 assert.equal(metadata.userinfo_endpoint,undefined);
 assert.equal((await request('http://127.0.0.1:'+server.address().port+'/.well-known/openid-configuration')).status,404);
});

async function exerciseOAuth(t,{offlineScope=true,remember=true,assertModern=true,verifyLegacyReuse=false}={}){
 TestAdapter.store.clear();
 const upstream=[];
 const fetchFn=async(url,options)=>{
  upstream.push({url:String(url),options});
  if(String(url)==='https://github.com/login/oauth/access_token')return new Response(JSON.stringify({access_token:'synthetic-github-token',token_type:'bearer',scope:'read:user'}),{status:200,headers:{'content-type':'application/json'}});
  if(String(url)==='https://api.github.com/user')return new Response(JSON.stringify({id:123456,login:'approved-user'}),{status:200,headers:{'content-type':'application/json'}});
  throw Error('Unexpected upstream URL');
 };
 const oauthTrace=[];
 const issuer=await createOAuthIssuer({env,publicUrl:ORIGIN,poolFactory:statefulPoolFactory,fetchFn,diagnostic:message=>oauthTrace.push(message),providerFactory:(c,options)=>new Provider(c.issuer,{...options,adapter:TestAdapter})});
 t.after(()=>issuer.close());
 const httpTrace=[];
 const authenticate=createVerifier({issuer:ORIGIN,audience:ORIGIN+'/mcp',allowedSubjects:['123456'],jwksUrl:ORIGIN+'/jwks',fetchJwks:async()=>({keys:[issuer.config.publicJwk]})});
 const server=createServer({publicUrl:ORIGIN,issuer:ORIGIN,authenticate,invoke:async(name,args,actor)=>({name,args,subject_verified:actor.subject==='123456'}),oauthHandler:issuer.handle,modernProtocol:true,diagnostic:message=>httpTrace.push(message)});server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));t.after(()=>new Promise(r=>server.close(r)));
 const port=server.address().port;
 const jar=new Map(),callback='https://chatgpt.com/connector_platform_oauth_redirect';
 const verifier='qwertyuiopasdfghjklzxcvbnmqwertyuiopasdfghjkl';
 const challenge=(await import('node:crypto')).createHash('sha256').update(verifier).digest('base64url');
 const auth=new URL(ORIGIN+'/authorize');for(const [k,v] of Object.entries({client_id:OAUTH_CLIENT_ID,redirect_uri:callback,response_type:'code',scope:'hosting:read hosting:stage'+(offlineScope?' offline_access':''),resource:ORIGIN+'/mcp',state:'chatgpt-state-fixture',code_challenge:challenge,code_challenge_method:'S256',prompt:'consent'}))auth.searchParams.set(k,v);
 let response=await getRequest(`http://127.0.0.1:${server.address().port}${auth.pathname}${auth.search}`);updateCookies(jar,response.headers['set-cookie']);
 assert.equal(response.status,303);assert.match(new URL(response.headers.location,ORIGIN).pathname,/^\/oauth\/interaction\//);
 const interactionCookie=[...jar.values()].find(c=>c.name===issuer.provider.cookieName('interaction'));assert.ok(interactionCookie);
 assert.equal(interactionCookie.path,'/oauth');assert.equal(interactionCookie.attrs.get('httponly'),true);assert.equal(interactionCookie.attrs.get('secure'),true);assert.equal(String(interactionCookie.attrs.get('samesite')).toLowerCase(),'lax');
 for(const route of ['/oauth/github/start','/oauth/github/callback'])assert.match(cookieHeader(jar,ORIGIN+route),/_interaction=/);
 for(const route of ['/mcp','/healthz','/oauth-other'])assert.doesNotMatch(cookieHeader(jar,ORIGIN+route),/(?:^|; )_interaction=/);
 response=await getRequest(localPath(response.headers.location,port),{Cookie:jar});updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,200);assert.match(response.body,/Doorgaan met GitHub/);assert.equal(response.headers['referrer-policy'],'no-referrer');assert.match(response.headers['content-security-policy'],/; form-action 'self';/);
 const uid=response.body.match(/\/oauth\/github\/start\?uid=([^"&]+)/)?.[1];assert.ok(uid);
 response=await getRequest(`http://127.0.0.1:${server.address().port}/oauth/github/start?uid=${uid}`,{Cookie:jar});assert.equal(response.status,302);
 const githubUrl=new URL(response.headers.location);assert.equal(githubUrl.origin,'https://github.com');const githubState=githubUrl.searchParams.get('state');assert.ok(githubState);
 response=await getRequest(`http://127.0.0.1:${server.address().port}/oauth/github/callback?code=fixture-code&state=${githubState}`,{Cookie:jar});updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,303);
 response=await getRequest(localPath(response.headers.location,port),{Cookie:jar});updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,303);
 const consentUrl=localPath(response.headers.location,port),consentUid=new URL(consentUrl).pathname.split('/').at(-1);
 response=await getRequest(consentUrl,{Cookie:jar});updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,200);assert.match(response.body,/hostinginformatie lezen/);
 // A same-origin browser navigation POST sends Origin: null under no-referrer.
 // Keep strict origin validation, and preserve the real origin for this form only.
 assert.equal(response.headers['referrer-policy'],'same-origin');
 assert.match(response.headers['content-security-policy'],/; form-action 'self' https:\/\/chatgpt\.com\/connector_platform_oauth_redirect;/);
 const browserOrigin=response.headers['referrer-policy']==='no-referrer'?'null':ORIGIN;
 const csrf=response.body.match(/name="csrf" value="([A-Za-z0-9_-]+)"/)?.[1];assert.ok(csrf);
 const form=new URLSearchParams({csrf,decision:remember&&!offlineScope?'approve_persistent':'approve'}).toString();
 const formUrl=`http://127.0.0.1:${server.address().port}/oauth/interaction/${consentUid}`;
 const formHeaders={Cookie:jar,'Content-Type':'application/x-www-form-urlencoded'};
 for(const origin of ['null','https://untrusted.example','https://chatgpt.com']){
  const rejected=await postRequest(formUrl,{...formHeaders,Origin:origin},form);
  assert.equal(rejected.status,403,rejected.body);
 }
 const wrongHost=await postRequest(formUrl,{...formHeaders,Origin:ORIGIN,Host:'untrusted.example'},form);
 assert.equal(wrongHost.status,403,wrongHost.body);
 response=await postRequest(formUrl,{...formHeaders,Origin:browserOrigin},form);updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,303,response.body);
 const nextUrl=localPath(response.headers.location,port);response=await getRequest(nextUrl,{Cookie:jar});updateCookies(jar,response.headers['set-cookie']);assert.equal(response.status,303,response.body);
 const callbackUrl=new URL(response.headers.location);assert.equal(callbackUrl.origin,'https://chatgpt.com');assert.equal(callbackUrl.searchParams.get('state'),'chatgpt-state-fixture');assert.equal(callbackUrl.searchParams.get('iss'),ORIGIN);const code=callbackUrl.searchParams.get('code');assert.ok(code);
 assert.ok(oauthTrace.includes('HMP_OAUTH_CALLBACK outcome=code_issued'));
 assert.ok(!oauthTrace.some(line=>line.includes(code)||line.includes(callbackUrl.searchParams.get('state'))));
 const tokenBody=new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:callback,client_id:OAUTH_CLIENT_ID,code_verifier:verifier,resource:ORIGIN+'/mcp'}).toString();
 response=await postRequest(`http://127.0.0.1:${server.address().port}/token`,{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},tokenBody);assert.equal(response.status,200,response.body);const token=JSON.parse(response.body);assert.equal(token.token_type,'Bearer');assert.equal(Boolean(token.refresh_token),remember);assert.ok(token.access_token);
 assert.deepEqual(oauthTrace.filter(x=>x.startsWith('HMP_OAUTH_GRANT')),['HMP_OAUTH_GRANT type=authorization_code refresh_issued='+(remember?'yes':'no')]);
 const claims=JSON.parse(Buffer.from(token.access_token.split('.')[1],'base64url').toString('utf8'));assert.equal(claims.iss,ORIGIN);assert.equal(claims.aud,ORIGIN+'/mcp');assert.equal(claims.sub,'123456');assert.ok(claims.scope.includes('hosting:read'));assert.ok(claims.scope.includes('hosting:stage'));
 const mcpUrl='http://127.0.0.1:'+port+'/mcp';
 const mcp=async(access,method,id=1,params={})=>postRequest(mcpUrl,{'Content-Type':'application/json',Accept:'application/json, text/event-stream',Authorization:'Bearer '+access,'MCP-Protocol-Version':'2025-11-25'},JSON.stringify({jsonrpc:'2.0',id,method,params}));
 for(const access of [token.access_token]){
  const initialized=await mcp(access,'initialize',1,{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'fixture',version:'1.0'}});
  assert.equal(initialized.status,200,'issued token rejected at initialize');assert.equal(JSON.parse(initialized.body).result.protocolVersion,'2025-11-25');
  const listed=await mcp(access,'tools/list',2);
  assert.equal(listed.status,200,'issued token rejected at tools/list');assert.ok(JSON.parse(listed.body).result.tools.some(t=>t.name==='list_websites'));
  assert.equal((await mcp(access,'tools/call',3,{name:'list_websites',arguments:{}})).status,200);
 }
 assert.equal((await mcp('invalid-fixture-token','tools/list')).status,401);
 if(!remember){
  if(verifyLegacyReuse){
   auth.searchParams.delete('prompt');
   auth.searchParams.set('state','fresh-reconnect-fixture');
   let reused=await getRequest(localPath(auth.href,port),{Cookie:jar});updateCookies(jar,reused.headers['set-cookie']);
   assert.equal(reused.status,303);
   assert.match(new URL(reused.headers.location,ORIGIN).pathname,/^\/oauth\/interaction\//,'reuse skipped explicit persistent-consent choice');
   const choiceUrl=localPath(reused.headers.location,port);
   reused=await getRequest(choiceUrl,{Cookie:jar});updateCookies(jar,reused.headers['set-cookie']);
   assert.match(reused.headers['content-security-policy'],/; form-action 'self' https:\/\/chatgpt\.com\/connector_platform_oauth_redirect;/);
   assert.equal(reused.status,200);assert.match(reused.body,/Toestaan en verbonden blijven/);assert.doesNotMatch(reused.body,/Doorgaan met GitHub/);
   const secondCsrf=reused.body.match(/name="csrf" value="([^"]+)"/)?.[1];assert.ok(secondCsrf);
   reused=await postRequest(choiceUrl,{...formHeaders,Origin:ORIGIN},new URLSearchParams({csrf:secondCsrf,decision:'approve_persistent'}).toString());updateCookies(jar,reused.headers['set-cookie']);
   assert.equal(reused.status,303);
   reused=await getRequest(localPath(reused.headers.location,port),{Cookie:jar});updateCookies(jar,reused.headers['set-cookie']);
   assert.equal(reused.status,303);const secondCallback=new URL(reused.headers.location,ORIGIN);
   assert.equal(secondCallback.origin,'https://chatgpt.com');assert.equal(secondCallback.searchParams.get('state'),'fresh-reconnect-fixture');
   const secondBody=new URLSearchParams(tokenBody);secondBody.set('code',secondCallback.searchParams.get('code'));
   const second=await postRequest('http://127.0.0.1:'+port+'/token',{'Content-Type':'application/x-www-form-urlencoded'},secondBody.toString());
   assert.equal(second.status,200);assert.ok(JSON.parse(second.body).refresh_token);
   assert.ok(oauthTrace.includes('HMP_OAUTH_GRANT type=authorization_code refresh_issued=yes'));
   auth.searchParams.set('state','reconnect-after-approval-fixture');
   const established=await getRequest(localPath(auth.href,port),{Cookie:jar});assert.equal(established.status,303);
   assert.equal(new URL(established.headers.location,ORIGIN).origin,'https://chatgpt.com','established persistent grant unexpectedly prompted again');
  }
  return;
 }
 if(!offlineScope){for(const key of TestAdapter.store.keys()){if(key.startsWith('Session:'))TestAdapter.store.delete(key);}}
 const refreshBody=new URLSearchParams({grant_type:'refresh_token',refresh_token:token.refresh_token,client_id:OAUTH_CLIENT_ID,resource:ORIGIN+'/mcp'}).toString();
 const refreshed=await postRequest('http://127.0.0.1:'+port+'/token',{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},refreshBody);
 assert.equal(refreshed.status,200,'standard refresh rejected');const rt=JSON.parse(refreshed.body);
 assert.ok(rt.access_token);assert.equal((await mcp(rt.access_token,'tools/list',4)).status,200,'refreshed token rejected at tools/list');
 assert.notEqual(rt.refresh_token,token.refresh_token);assert.ok(rt.refresh_token);
 assert.ok(oauthTrace.includes('HMP_OAUTH_GRANT type=refresh_token refresh_issued=yes'));
 assert.ok(!oauthTrace.some(line=>line.includes(rt.access_token)||line.includes(rt.refresh_token)));
 const newClaims=JSON.parse(Buffer.from(rt.access_token.split('.')[1],'base64url').toString('utf8'));
 assert.equal(newClaims.scope,claims.scope);assert.equal(newClaims.aud,claims.aud);
 if(!assertModern){
  const rotated=new URLSearchParams({grant_type:'refresh_token',refresh_token:rt.refresh_token,client_id:OAUTH_CLIENT_ID,resource:ORIGIN+'/mcp'}).toString();
  const replay=await postRequest('http://127.0.0.1:'+port+'/token',{'Content-Type':'application/x-www-form-urlencoded'},refreshBody);
  assert.equal(replay.status,400);assert.equal(JSON.parse(replay.body).error,'invalid_grant');
  const following=await postRequest('http://127.0.0.1:'+port+'/token',{'Content-Type':'application/x-www-form-urlencoded'},rotated);
  assert.equal(following.status,400,'rotated family survived replay revocation');
  return;
 }
 // The current stateless MCP protocol must work with actual issued tokens.
 const modernMeta={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientInfo':{name:'fixture',version:'1.0'},'io.modelcontextprotocol/clientCapabilities':{}};
 const modern=async(method,params={},headers={},access=rt.access_token,id=77)=>postRequest(mcpUrl,{'Content-Type':'application/json',Accept:'application/json, text/event-stream',Authorization:'Bearer '+access,'MCP-Protocol-Version':'2026-07-28','Mcp-Method':method,...(method==='tools/call'?{'Mcp-Name':params.name}:{}),...headers},JSON.stringify({jsonrpc:'2.0',id,method,params:{_meta:modernMeta,...params}}));
 const discovery=await modern('server/discover');
 assert.equal(discovery.status,200,discovery.body);const discovered=JSON.parse(discovery.body);
 assert.equal(discovered.id,77);assert.equal(discovered.result.resultType,'complete');assert.ok(discovered.result.supportedVersions.includes('2026-07-28'));assert.ok(discovered.result.capabilities.tools);assert.equal(discovered.result._meta['io.modelcontextprotocol/serverInfo'].version,'0.3.22');
 const modernList=await modern('tools/list');assert.equal(modernList.status,200,modernList.body);const listed=JSON.parse(modernList.body).result;
 assert.equal(listed.resultType,'complete');assert.ok(listed.tools.some(t=>t.name==='list_websites'));assert.deepEqual(listed.tools,JSON.parse((await mcp(rt.access_token,'tools/list')).body).result.tools);
 const call=await modern('tools/call',{name:'list_websites',arguments:{}});assert.equal(call.status,200,call.body);assert.equal(JSON.parse(call.body).result.resultType,'complete');assert.equal(JSON.parse(call.body).result.structuredContent.subject_verified,true);
 const denied=await modern('tools/call',{name:'list_websites',arguments:{}},{'Mcp-Name':'different_tool'});assert.equal(denied.status,400);assert.equal(JSON.parse(denied.body).error.code,-32020);
 const methodMismatch=await modern('tools/list',{}, {'Mcp-Method':'tools/call'});assert.equal(methodMismatch.status,400);
 const versionMismatch=await modern('tools/list',{}, {'MCP-Protocol-Version':'2025-11-25'});assert.equal(versionMismatch.status,400);
 const missingCaps=await modern('tools/list',{_meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28'}});assert.equal(missingCaps.status,400);assert.equal(JSON.parse(missingCaps.body).error.code,-32602);
 const unsupported=await modern('tools/list',{}, {'MCP-Protocol-Version':'2099-01-01'});assert.equal(unsupported.status,400);assert.equal(JSON.parse(unsupported.body).error.code,-32022);assert.equal(JSON.parse(unsupported.body).id,77);assert.ok(JSON.parse(unsupported.body).error.data.supported.includes('2026-07-28'));
 const unknown=await modern('resources/list');assert.equal(unknown.status,404);assert.equal(JSON.parse(unknown.body).error.code,-32601);
 assert.equal((await modern('tools/list',{}, {},'invalid-fixture-token')).status,401);
 assert.equal((await modern('tools/list',{cursor:'invalid-cursor'})).status,400);
 assert.equal((await modern('tools/call',{name:'list_websites',arguments:{},requestState:'not-supported'})).status,400);
 assert.equal((await modern('tools/call',{name:'list_websites',arguments:{}},{'Mcp-Name':'=?base64?'+Buffer.from('list_websites').toString('base64')+'?='})).status,200);
 assert.ok(httpTrace.includes('HMP_HTTP route=mcp status=200 rpc=server/discover auth=verified reason=none'));
 assert.ok(httpTrace.includes('HMP_HTTP route=mcp status=400 rpc=tools/call auth=verified reason=HEADER_MISMATCH'));
 assert.ok(httpTrace.some(l=>l==='HMP_HTTP route=mcp status=200 rpc=tools/list auth=verified reason=none'));
 assert.ok(httpTrace.some(l=>l==='HMP_HTTP route=mcp status=401 rpc=none auth=rejected reason=INVALID_TOKEN'));
 assert.doesNotMatch(httpTrace.join(' '),/synthetic-github-token|invalid-fixture-token|chatgpt-state-fixture/);
 assert.deepEqual(upstream.map(x=>x.url),['https://github.com/login/oauth/access_token','https://api.github.com/user']);
}

test('OAuth authorization completes GitHub login, explicit consent, PKCE token exchange and refresh issuance',t=>exerciseOAuth(t));
test('ChatGPT normal scopes refresh only following explicit persistent consent, without browser session',t=>exerciseOAuth(t,{offlineScope:false,remember:true,assertModern:false}));
test('ChatGPT normal scopes and single-session consent do not issue a refresh token',t=>exerciseOAuth(t,{offlineScope:false,remember:false,assertModern:false}));

test('Silently reused legacy grant must show the new persistent choice; a durable grant does not loop',t=>exerciseOAuth(t,{offlineScope:false,remember:false,assertModern:false,verifyLegacyReuse:true}));

test('OAuth failure diagnostics log only static phase and category without request data or raw exceptions',async t=>{
 TestAdapter.store.clear();
 const diagnostics=[];
 const issuer=await createOAuthIssuer({env,publicUrl:ORIGIN,poolFactory:statefulPoolFactory,diagnostic:message=>diagnostics.push(message),providerFactory:(c,options)=>new Provider(c.issuer,{...options,adapter:TestAdapter})});
 t.after(()=>issuer.close());
 const server=createServer({publicUrl:ORIGIN,issuer:ORIGIN,authenticate:async()=>{throw Error('not authorized')},invoke:async()=>{throw Error('not used')},oauthHandler:issuer.handle});server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));t.after(()=>new Promise(r=>server.close(r)));
 const url=`http://127.0.0.1:${server.address().port}/oauth/interaction/synthetic-private-uid?code=synthetic-private-code`;
 let response=await getRequest(url);assert.equal(response.status,400);assert.match(response.body,/kies opnieuw Verbinden/);
 assert.doesNotMatch(response.body,/synthetic-private/);
 assert.equal(diagnostics[0],'HMP_OAUTH_FAILURE phase=interaction_session category=MISSING_INTERACTION_COOKIE');
 issuer.provider.interactionDetails=async()=>{throw Object.assign(new Error('synthetic-private-database-message'),{code:'ER_BAD_FIELD_ERROR'});};
 response=await getRequest(url);assert.equal(response.status,500);assert.equal(diagnostics[1],'HMP_OAUTH_FAILURE phase=interaction_session category=ER_BAD_FIELD_ERROR');
 issuer.provider.interactionDetails=async()=>{throw Object.assign(new Error('synthetic-private-exception'),{code:'synthetic-private-code'});};
 response=await getRequest(url);assert.equal(response.status,500);assert.equal(diagnostics[2],'HMP_OAUTH_FAILURE phase=interaction_session category=UNCLASSIFIED');
 assert.doesNotMatch(diagnostics.join(' '),/synthetic-private/);
});

test('Expired OAuth interaction rejects a stale signed cookie without redirecting or issuing a token',async t=>{
 TestAdapter.store.clear();
 const diagnostics=[];
 const issuer=await createOAuthIssuer({env,publicUrl:ORIGIN,poolFactory:statefulPoolFactory,diagnostic:message=>diagnostics.push(message),providerFactory:(c,options)=>new Provider(c.issuer,{...options,adapter:TestAdapter})});
 t.after(()=>issuer.close());
 const server=createServer({publicUrl:ORIGIN,issuer:ORIGIN,authenticate:async()=>{throw Error('not authorized')},invoke:async()=>{throw Error('not used')},oauthHandler:issuer.handle});
 server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));t.after(()=>new Promise(r=>server.close(r)));
 const port=server.address().port;
 const auth=new URL(ORIGIN+'/authorize');
 const challenge=(await import('node:crypto')).createHash('sha256').update('stale-fixture-verifier'.repeat(3)).digest('base64url');
 for(const [k,v] of Object.entries({client_id:OAUTH_CLIENT_ID,redirect_uri:'https://chatgpt.com/connector_platform_oauth_redirect',response_type:'code',scope:'hosting:read',resource:ORIGIN+'/mcp',state:'stale-private-fixture-state',code_challenge:challenge,code_challenge_method:'S256'}))auth.searchParams.set(k,v);
 const fresh=await getRequest(localPath(auth.href,port));assert.equal(fresh.status,303);
 const jar=new Map();updateCookies(jar,fresh.headers['set-cookie']);
 const url=localPath(fresh.headers.location,port);
 assert.equal((await getRequest(url,{Cookie:jar})).status,200);
 const interactionKey=[...TestAdapter.store.keys()].find(k=>k.startsWith('Interaction:'));assert.ok(interactionKey);
 TestAdapter.store.delete(interactionKey);
 const stale=await getRequest(url,{Cookie:jar});
 assert.equal(stale.status,400);assert.match(stale.body,/Aanmeldsessie niet meer actief/);
 assert.doesNotMatch(stale.body,/stale-private-fixture-state|access_token|refresh_token/);
 assert.equal(stale.headers.location,undefined);assert.equal(stale.headers['cache-control'],'no-store');
 assert.deepEqual(diagnostics,['HMP_OAUTH_FAILURE phase=interaction_session category=MISSING_INTERACTION_SESSION']);
 const restarted=await getRequest(localPath(auth.href,port));assert.equal(restarted.status,303);
 const newJar=new Map();updateCookies(newJar,restarted.headers['set-cookie']);
 const view=await getRequest(localPath(restarted.headers.location,port),{Cookie:newJar});
 assert.equal(view.status,200);assert.match(view.body,/Doorgaan met GitHub/);
});
