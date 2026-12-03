// Actual OAuth library + real Worker gateway. All identities and data are synthetic.
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,createHash,verify} from 'node:crypto';
import {readdir,readFile} from 'node:fs/promises';
import {join,resolve} from 'node:path';
import {Miniflare,Response,convertV4MiniflareOptions} from 'miniflare';
const ISSUER='https://auth.example.test',WP='https://wordpress.example.test/mcp',GATE='https://gateway.example.test/mcp',BACK='https://backend.example.test/mcp',CB='https://client.example.test/callback',SUB='123456789';
const gatewayPath=process.env.HMP_TEST_GATEWAY_BUNDLE;
assert.ok(gatewayPath,'previously built local gateway bundle required');
// The pinned CLI names the bundle from its entrypoint. Resolve the newly
// built authorization fixture, not a hard-coded gateway worker.js path.
const output=resolve('.cloudflare/output/v1/workers');
const entries=(await readdir(output,{recursive:true,withFileTypes:true})).filter(e=>e.isFile()&&/\.(m?js)$/.test(e.name));
const authBundles=[];
for(const entry of entries){
 const file=join(entry.parentPath,entry.name);
 const source=await readFile(file,'utf8');
 if(source.includes('Local OAuth request rejected')&&source.includes('Scope/resource denied')&&source.includes('Fixture only'))authBundles.push(file);
}
assert.equal(authBundles.length,1,'exactly one freshly built local authorization fixture; candidates: '+entries.map(e=>e.name).join(', '));
const authPath=authBundles[0];
assert.notEqual(resolve(gatewayPath),resolve(authPath),'authorization and gateway bundles must be distinct');
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const base={modules:true,compatibilityDate:'2026-11-22',compatibilityFlags:['nodejs_compat','global_fetch_strictly_public']};
let forwards=0,fixtureError=null;
const mf=new Miniflare(await convertV4MiniflareOptions({host:'127.0.0.1',port:0,workers:[
 {...base,name:'hmp-local-oauth-fixture',routes:['auth.example.test/*'],scriptPath:authPath,bindings:{HMP_FIXTURE_MODE:'local-only'},kvNamespaces:{OAUTH_KV:'local-oauth-test-kv'},outboundService:async()=>new Response('External networking denied',{status:403})},
 {...base,name:'hmp-fixture-gateway',routes:['gateway.example.test/*'],scriptPath:gatewayPath,bindings:{HMP_MCP_RESOURCE:GATE,HMP_AUTH_ISSUER:ISSUER,HMP_BACKEND_ORIGIN:new URL(BACK).origin,HMP_TENANT:'fixture-tenant',HMP_SUBJECT:SUB,HMP_KEY_ID:'fixture-key',HMP_SIGNING_PRIVATE_JWK:JSON.stringify(privateKey.export({format:'jwk'}))},serviceBindings:{AUTH_SERVER:'hmp-local-oauth-fixture'},outboundService:async request=>{
  try{
   assert.equal(request.url,BACK);assert.equal(request.method,'POST');
   const assertion=request.headers.get('authorization');assert.match(assertion,/^Bearer /);
   const [h,p,s]=assertion.slice(7).split('.');assert.ok(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')));
   const bytes=Buffer.from(await request.arrayBuffer()),claims=JSON.parse(Buffer.from(p,'base64url'));
   assert.equal(claims.sub,SUB);assert.equal(claims.aud,BACK);assert.equal(claims.scope,'hosting:read');assert.equal(claims.body_sha256,createHash('sha256').update(bytes).digest('hex'));
   assert.equal(request.headers.get('cookie'),null);
   const rpc=JSON.parse(bytes);assert.equal(rpc.method,'tools/list');forwards++;
   return Response.json({jsonrpc:'2.0',id:rpc.id,result:{tools:[]}});
  }catch(e){fixtureError=String(e.message).slice(0,300);return new Response('Fixture request denied',{status:502});}
 }},
 {...base,name:'hmp-wp-resource-fixture',routes:['wordpress.example.test/*'],script:"export default {async fetch(req,env){const h=req.headers.get('authorization');if(!h?.startsWith('Bearer '))return new Response(null,{status:401});const c=await env.AUTH_SERVER.validateToken('https://wordpress.example.test/mcp',h.slice(7));return new Response(null,{status:c?.scope?.includes('sites:read')?200:401});}}",serviceBindings:{AUTH_SERVER:'hmp-local-oauth-fixture'},outboundService:async()=>new Response('External networking denied',{status:403})}
]}));
const pass=x=>console.log('PASS: '+x);
const nonce=()=>randomBytes(32).toString('base64url');
const local=(url,init={})=>{assert.ok([ISSUER,GATE.slice(0,-4),WP.slice(0,-4)].includes(new URL(url).origin),'local fixture destinations only');return mf.dispatchFetch(url,{...init,redirect:'manual'});};
const form=data=>({method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(data).toString()});
const cookie=new Map();
async function browser(url,init={}){
 const headers=new Headers(init.headers);if(cookie.size)headers.set('Cookie',[...cookie].map(([k,v])=>k+'='+v).join('; '));
 const r=await local(url,{...init,headers});
 for(const c of r.headers.getSetCookie()){const pair=c.split(';')[0],i=pair.indexOf('=');if(pair.slice(i+1))cookie.set(pair.slice(0,i),pair.slice(i+1));else cookie.delete(pair.slice(0,i));}
 return r;
}
const rpc=(token)=>local(GATE,{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json, text/event-stream',Authorization:'Bearer '+token},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})});
const wordpress=token=>local(WP,{headers:{Authorization:'Bearer '+token}});
let meta,client;
async function authorize(resource,scope,decision='approve',expected=200){
 cookie.clear();const verifier=nonce(),state=nonce(),challenge=createHash('sha256').update(verifier).digest('base64url');
 const url=ISSUER+'/authorize?'+new URLSearchParams({client_id:client,redirect_uri:CB,response_type:'code',scope,state,code_challenge:challenge,code_challenge_method:'S256',...(resource?{resource}:{})});
 const start=await browser(url);assert.equal(start.status,expected,'authorization resource and scope policy');
 if(expected!==200)return;
 const {handle}=await start.json();assert.ok(handle);
 const finish=await browser(ISSUER+'/authorize',{...form({handle,decision}),headers:{'Content-Type':'application/x-www-form-urlencoded',Origin:ISSUER,Referer:ISSUER+'/authorize'}});
 assert.equal(finish.status,302,'fixture consent response');
 const target=new URL(finish.headers.get('location'));assert.equal(target.origin,new URL(CB).origin);assert.equal(target.searchParams.get('state'),state);
 if(decision==='deny'){assert.equal(target.searchParams.get('error'),'access_denied');assert.equal(target.searchParams.get('code'),null);return;}
 const code=target.searchParams.get('code');assert.ok(code);return{code,verifier,resource:resource??WP};
}
const exchange=(grant,over={})=>local(meta.token_endpoint,form({grant_type:'authorization_code',code:grant.code,client_id:client,redirect_uri:CB,code_verifier:grant.verifier,resource:grant.resource,...over}));
const refresh=(token,resource,extra={})=>local(meta.token_endpoint,form({grant_type:'refresh_token',refresh_token:token,client_id:client,resource,...extra}));
async function tokens(response){assert.equal(response.status,200,'token exchange');const value=await response.json();assert.ok(value.access_token&&value.refresh_token);return value;}
try{
 const discovery=await local(ISSUER+'/.well-known/oauth-authorization-server');assert.equal(discovery.status,200);meta=await discovery.json();assert.equal(meta.issuer,ISSUER);assert.ok(meta.code_challenge_methods_supported.includes('S256'));
 const registration=await local(meta.registration_endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({client_name:'Local fixture',redirect_uris:[CB],token_endpoint_auth_method:'none',grant_types:['authorization_code','refresh_token'],response_types:['code']})});assert.equal(registration.status,201);client=(await registration.json()).client_id;assert.ok(client);pass('actual authorization-server discovery and public-client registration');
 await authorize(GATE,'sites:read','approve',403);await authorize(WP,'hosting:read','approve',403);await authorize(GATE,'hosting:read sites:read','approve',403);await authorize(GATE,'offline_access','approve',403);pass('scope/resource mismatches rejected before consent');
 await authorize(GATE,'hosting:read offline_access','deny');pass('explicit consent denial issues no code');
 // Omitted resource remains the original WordPress resource, not hosting.
 const old=await tokens(await exchange(await authorize(null,'sites:read offline_access')));assert.equal((await wordpress(old.access_token)).status,200);assert.equal((await rpc(old.access_token)).status,401);assert.equal(forwards,0);pass('default WordPress audience preserved; its grant cannot access hosting');
 const grant=await authorize(GATE,'hosting:read offline_access');
 assert.equal((await exchange(grant,{code_verifier:nonce()})).status,400);pass('wrong PKCE verifier denied');
 const host=await tokens(await exchange(grant));assert.equal((await wordpress(host.access_token)).status,401);
 const read=await rpc(host.access_token);assert.equal(read.status,200,fixtureError??'authorized hosting request');assert.deepEqual(await read.json(),{jsonrpc:'2.0',id:1,result:{tools:[]}});assert.equal(forwards,1);pass('hosting consent and PKCE exchange; actual OAuth token reaches only the approved gateway');
 assert.equal((await refresh(old.refresh_token,GATE)).status,400);assert.equal((await refresh(host.refresh_token,WP)).status,400);pass('refresh cannot change the resource');
 const freshWP=await tokens(await refresh(old.refresh_token,WP));assert.equal((await wordpress(freshWP.access_token)).status,200);assert.equal((await rpc(freshWP.access_token)).status,401);pass('WordPress refresh retains its original access');
 const fresh=await tokens(await refresh(host.refresh_token,GATE));assert.equal((await wordpress(fresh.access_token)).status,401);assert.equal((await rpc(fresh.access_token)).status,200);assert.equal(forwards,2);pass('hosting refresh retains its own audience and scope');
 const revoked=await local(meta.revocation_endpoint,form({token:fresh.access_token,token_type_hint:'access_token',client_id:client}));assert.equal(revoked.status,200);assert.equal((await rpc(fresh.access_token)).status,401);assert.equal(forwards,2);assert.equal((await wordpress(freshWP.access_token)).status,200);pass('hosting revocation does not affect WordPress');
 // RFC 6749 section 10.5: replay of the already-exchanged code revokes
 // the grant and every associated token. Exercise refresh before replay.
 const beforeReplay=await tokens(await refresh(fresh.refresh_token,GATE));
 assert.equal((await rpc(beforeReplay.access_token)).status,200);assert.equal(forwards,3);
 const replayed=await exchange(grant);assert.equal(replayed.status,400);assert.equal((await replayed.json()).error,'invalid_grant');
 assert.equal((await rpc(beforeReplay.access_token)).status,401);assert.equal((await rpc(host.access_token)).status,401);
 assert.equal((await refresh(beforeReplay.refresh_token,GATE)).status,400);assert.equal(forwards,3);
 assert.equal((await wordpress(freshWP.access_token)).status,200);
 pass('authorization-code replay revokes the entire hosting grant without affecting WordPress');
}finally{await mf.dispose();}
