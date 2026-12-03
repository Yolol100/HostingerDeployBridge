// A real local workerd resource server, with a synthetic service-binding authority.
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,verify} from 'node:crypto';
import {Miniflare,Response,convertV4MiniflareOptions} from 'miniflare';
const gateway='https://gateway.example.test/mcp', issuer='https://auth.example.test', backend='https://backend.example.test/mcp';
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const bindings={HMP_MCP_RESOURCE:gateway,HMP_AUTH_ISSUER:issuer,HMP_BACKEND_ORIGIN:new URL(backend).origin,HMP_TENANT:'fixture-tenant',HMP_SUBJECT:'123456789',HMP_KEY_ID:'fixture-key',HMP_SIGNING_PRIVATE_JWK:JSON.stringify(privateKey.export({format:'jwk'}))};
const common={modules:true,compatibilityDate:'2026-11-22',compatibilityFlags:['nodejs_compat','global_fetch_strictly_public']};
let forwarded=0, attempts=0, fixtureError=null, redirectStatus=null, withLocation=false;
const mf=new Miniflare(await convertV4MiniflareOptions({host:'127.0.0.1',port:0,workers:[
 {...common,name:'hmp-fixture-gateway',scriptPath:'.cloudflare/output/v1/workers/default/bundle/worker.js',routes:['gateway.example.test/*'],bindings,serviceBindings:{AUTH_SERVER:'hmp-fixture-auth'},outboundService:async request=>{
  attempts++;try{
  assert.equal(request.url,backend);assert.equal(request.method,'POST');
  const assertion=request.headers.get('authorization');assert.match(assertion,/^Bearer /);
  assert.notEqual(assertion,'Bearer fixture-hosting-token');assert.equal(request.headers.get('cookie'),null);
  const [h,p,s]=assertion.slice(7).split('.');
  assert.ok(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')));
  const claims=JSON.parse(Buffer.from(p,'base64url'));const bytes=Buffer.from(await request.arrayBuffer());
  assert.equal(claims.aud,backend);assert.equal(claims.scope,'hosting:read');assert.equal(claims.body_sha256,createHash('sha256').update(bytes).digest('hex'));assert.equal(claims.sub,'123456789');
  const rpc=JSON.parse(bytes);assert.equal(rpc.method,'tools/list');
  forwarded++;
  if(redirectStatus!==null)return new Response(null,{status:redirectStatus,headers:withLocation?{Location:'https://redirect-denied.example.test/mcp'}:{}});
  return Response.json({jsonrpc:'2.0',id:rpc.id,result:{tools:[]}});
  }catch(e){fixtureError=String(e.message).slice(0,400);return new Response('fixture assertion failed',{status:502});}
 }},
 {...common,name:'hmp-fixture-auth',script:"import {WorkerEntrypoint} from 'cloudflare:workers'; export default class extends WorkerEntrypoint { async validateToken(resource,token){ if(resource!=='https://gateway.example.test/mcp'||!['fixture-hosting-token','fixture-wp-token','fixture-other-tenant-token'].includes(token))return null; return {audience:resource,expiresAt:Math.floor(Date.now()/1000)+90,scope:token==='fixture-wp-token'?['sites:read']:['hosting:read'],userId:'123456789',clientId:'fixture-client',props:{userId:'123456789',tenantId:token==='fixture-other-tenant-token'?'other':'fixture-tenant'}}; } }",outboundService:async()=>new Response('blocked',{status:403})}
]}));
const rpc=(token,method='tools/list',params={})=>mf.dispatchFetch(gateway,{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json, text/event-stream',...(token?{Authorization:'Bearer '+token}:{}),Cookie:'fixture-cookie'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
try{
 const discovery=await mf.dispatchFetch(new URL(gateway).origin+'/.well-known/oauth-protected-resource/mcp');
 assert.equal(discovery.status,200);const metadata=await discovery.json();assert.equal(metadata.resource,gateway);assert.deepEqual(metadata.authorization_servers,[issuer]);
 assert.equal((await rpc(null)).status,401);
 assert.equal((await rpc('invalid-token')).status,401);
 assert.equal((await rpc('fixture-wp-token')).status,403);
 assert.equal((await rpc('fixture-other-tenant-token')).status,403);
 assert.equal((await rpc('fixture-hosting-token','tools/call',{name:'apply_file_plan'})).status,400);
 assert.equal(forwarded,0);
 const good=await rpc('fixture-hosting-token');const goodBody=await good.json();assert.equal(good.status,200,JSON.stringify({attempts,forwarded,fixtureError,response:goodBody}));assert.deepEqual(goodBody,{jsonrpc:'2.0',id:1,result:{tools:[]}});assert.equal(forwarded,1);
 console.log('PASS: real worker discovery, unauthorized requests, cross-scope and cross-tenant denial, write denial, signed read-only request with isolated synthetic authority');
 for(const status of [301,302,303,304,307,308])for(const location of [false,true]){
  redirectStatus=status;withLocation=location;const before=attempts;
  const response=await rpc('fixture-hosting-token');assert.equal(response.status,502);assert.equal(response.headers.get('location'),null);assert.deepEqual(await response.json(),{error:'UPSTREAM_UNVERIFIED'});assert.equal(attempts,before+1,'exactly one upstream request; redirect must never be followed');assert.equal(fixtureError,null);
 }
 console.log('PASS: 12 redirect cases refused by real Worker without another network request');
}finally{await mf.dispose();}
