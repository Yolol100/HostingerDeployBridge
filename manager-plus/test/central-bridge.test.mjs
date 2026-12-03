import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {once} from 'node:events';
import http from 'node:http';
import {BRIDGE_TOOLS,authorizedPrincipal,makeAssertion,utf8,parseReadOnlyRpc} from '../src/bridge-protocol.mjs';
import {createBridgeVerifier} from '../src/bridge-verifier.mjs';
import {createServer,configure,handler} from '../src/server.mjs';
import {HostingerProvider} from '../src/provider.mjs';
import {createGatewayHandler,importSigningKey,gatewayConfig} from '../gateway/handler.mjs';
import {resourcePolicy as rawResourcePolicy} from '../auth-extension/resource-policy.mjs';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const publicJwk=publicKey.export({format:'jwk'}),key=await importSigningKey(JSON.stringify(privateKey.export({format:'jwk'})));
const BACK='https://backend.example.test',GATE='https://gateway.example.test',ISSUER='https://auth.example.test',SUB='123456',TENANT='test-tenant',KID='fixture-key';
const config=gatewayConfig({HMP_MCP_RESOURCE:GATE+'/mcp',HMP_AUTH_ISSUER:ISSUER,HMP_BACKEND_ORIGIN:BACK,HMP_TENANT:TENANT,HMP_SUBJECT:SUB,HMP_KEY_ID:KID});
const rpc=(method,params={},id=1)=>utf8(JSON.stringify({jsonrpc:'2.0',method,params,id}));
const now=()=>Math.floor(Date.now()/1000);
const claims=(override={})=>({auth:{audience:config.resource,userId:SUB,scope:['hosting:read'],expiresAt:now()+90,token:'opaque-fixture-user-token',...override},props:{tenantId:TENANT,userId:SUB}});
const req=(body,headers={})=>new Request(config.resource,{method:'POST',headers:{Authorization:'Bearer opaque-fixture-user-token','Content-Type':'application/json',Accept:'application/json, text/event-stream',...headers},body});
const options={issuer:GATE,backend:BACK,subject:SUB,publicJwk,kid:KID};
const signed=(bytes,override={})=>makeAssertion({issuer:GATE,backend:BACK,subject:SUB,expiresAt:now()+90,bytes,key,kid:KID,...override});
function httpRequest(url,opts,bytes){return new Promise((resolve,reject)=>{const r=http.request(url,opts,res=>{let parts=[];res.on('data',x=>parts.push(x));res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,bytes:Buffer.concat(parts)}));});r.on('error',reject);r.end(bytes);});}
const bridgeEnv={HMP_PUBLIC_URL:BACK,HMP_AUTH_MODE:'central-gateway-read-only',HMP_GATEWAY_ORIGIN:GATE,HMP_BRIDGE_SUBJECT:SUB,HMP_BRIDGE_KEY_ID:KID,HMP_BRIDGE_PUBLIC_JWK:JSON.stringify(publicJwk),HMP_HOSTINGER_API_TOKEN:'synthetic-provider-token',HMP_ALLOWED_ORDERS:'[1]'};
const staging='https://gateway.example.test/mcp';
const resourcePolicy=env=>rawResourcePolicy(env,staging);
const wp='https://wordpress.example.test/mcp';
const base={MCP_SERVER_URL:wp,DEPLOYMENT_MODE:'staging',HMP_ENABLE_HOSTING_RESOURCE:'true',HMP_HOSTING_RESOURCE:staging};
test('central resource disabled leaves original audience and scopes unchanged',()=>{const p=resourcePolicy({MCP_SERVER_URL:wp});assert.deepEqual(p.resources,[wp]);assert.deepEqual(p.scopesSupported,['sites:read','offline_access']);assert.equal(p.defaultResource,wp);assert.equal(p.legacyGrantResource,wp);});
test('central policy preserves old grants and exact new scope',()=>{const p=resourcePolicy(base);assert.deepEqual(p.resources,[wp,staging]);assert.equal(p.legacyGrantResource,wp);assert.equal(p.defaultResource,wp);for(const v of [{resource:wp,scope:['sites:read']},{resource:wp,scope:['offline_access']},{resource:staging,scope:['hosting:read','offline_access']}])assert.equal(p.accept(v),true);for(const v of [{resource:staging,scope:['sites:read']},{resource:wp,scope:['hosting:read']},{resource:staging,scope:['hosting:read','hosting:stage']},{resource:staging,scope:['offline_access']},{resource:staging,scope:['hosting:read','sites:read']},{resource:'https://wrong.example.test/mcp',scope:['hosting:read']},{scope:['hosting:read']}])assert.equal(p.accept(v),false);});
test('central scope cannot be enabled on production or arbitrary origins',()=>{assert.throws(()=>resourcePolicy({...base,DEPLOYMENT_MODE:'production'}));assert.throws(()=>resourcePolicy({...base,HMP_HOSTING_RESOURCE:'https://other.example.test/mcp'}));});
test('gateway identity and expiry exact, no old WordPress grants or cross-tenant tokens',()=>{assert.equal(authorizedPrincipal(claims().auth,claims().props,config).subject,SUB);for(const o of [{audience:wp},{userId:'999999'},{scope:['sites:read']},{scope:['hosting:read','hosting:stage']},{expiresAt:now()},{expiresAt:undefined}])assert.throws(()=>authorizedPrincipal(claims(o).auth,claims().props,config));assert.throws(()=>authorizedPrincipal(claims().auth,{...claims().props,tenantId:'another'},config));});
test('gateway and backend reject non-allowlisted methods and tools',()=>{for(const name of ['apply_file_plan','rollback_file_plan','prepare_attachment','prepare_text_change','clear_staging_cache','file_plan_status','read_exact_text','unknown'])assert.throws(()=>parseReadOnlyRpc(rpc('tools/call',{name})));assert.throws(()=>parseReadOnlyRpc(rpc('resources/read')));assert.throws(()=>parseReadOnlyRpc(utf8('[{}]')));for(const name of BRIDGE_TOOLS)assert.equal(parseReadOnlyRpc(rpc('tools/call',{name})).params.name,name);});
test('backend accepts a real signature once and binds exact bytes',async()=>{const v=createBridgeVerifier(options),raw=rpc('tools/list'),header=await signed(raw);const a=await v.authenticate(header);await v.validateMessage(a,raw,{method:'POST',url:'/mcp'});await assert.rejects(v.validateMessage(a,raw,{method:'POST',url:'/mcp'}),/BRIDGE_REPLAY/);const b=await v.authenticate(await signed(raw));await assert.rejects(v.validateMessage(b,rpc('tools/list',{},2),{method:'POST',url:'/mcp'}),/BRIDGE_BODY_MISMATCH/);});
test('backend rejects expired, wrong issuer, subject, destination, forged key and opaque token',async()=>{const v=createBridgeVerifier(options),raw=rpc('tools/list');for(const override of [{issuer:'https://evil.example.test'},{backend:'https://other.example.test'},{subject:'999999'},{kid:'wrong'},{now:now()-60}])await assert.rejects(v.authenticate(await signed(raw,override)));await assert.rejects(v.authenticate('Bearer opaque-fixture-user-token'));const h=await signed(raw);await assert.rejects(v.authenticate(h.replace(/\.[A-Za-z0-9_-]+$/,'.AA')));});
test('bridge configuration cannot enable writes or staging policies',()=>{const c=configure(bridgeEnv);assert.equal(c.protectedMetadata,false);assert.deepEqual(c.toolCatalog.map(x=>x.name),BRIDGE_TOOLS);assert.throws(()=>configure({...bridgeEnv,HMP_ENABLE_LOCAL_WRITES:'true'}));assert.throws(()=>configure({...bridgeEnv,HMP_DURABLE_STATE_CONFIRMED:'true'}));assert.throws(()=>configure({...bridgeEnv,HMP_BRIDGE_PUBLIC_JWK:JSON.stringify(privateKey.export({format:'jwk'}))}));assert.throws(()=>configure({...bridgeEnv,HMP_STAGING_POLICIES:JSON.stringify([{site:'stage.example.test',parent:'example.test',root:'/home/test/public_html/stage',prefixes:['assets'],allowCreate:false,allowCache:false}])}));});
test('gateway blocks unauthorized requests before signing or forwarding',async()=>{let count=0;const dispatch=createGatewayHandler({config,key,forward:async()=>{count++;return new Response('{}',{headers:{'content-type':'application/json'}});}});assert.equal((await dispatch(req(rpc('tools/list')),claims({scope:['sites:read']}))).status,403);assert.equal((await dispatch(req(rpc('tools/call',{name:'apply_file_plan'})),claims())).status,400);assert.equal((await dispatch(req(rpc('tools/list'),{Origin:'https://evil.example.test'}),claims())).status,403);assert.equal((await dispatch(req(new Uint8Array(256*1024+1)),claims())).status,413);assert.equal(count,0);});
test('gateway discards redirect and non-JSON backend response',async()=>{for(const response of [new Response('not json',{headers:{'content-type':'text/html'}}),new Response('',{status:302,headers:{Location:'https://other.example.test'}})]){const dispatch=createGatewayHandler({config,key,forward:async()=>response});assert.equal((await dispatch(req(rpc('tools/list')),claims())).status,502);}});
test('real HTTP Node backend and gateway with synthetic authorized principal, no token passthrough',async t=>{const c=configure(bridgeEnv);let calls=0;c.invoke=async(name,args,actor)=>{calls++;assert.equal(actor.subject,SUB);assert.deepEqual([...actor.scopes],['hosting:read']);return {name,fixture:true};};const server=createServer(c);server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>new Promise(r=>server.close(r)));const root='http://127.0.0.1:'+server.address().port;let last=null;const dispatch=createGatewayHandler({config,key,forward:async(url,options)=>{assert.equal(url,BACK+'/mcp');assert.equal(options.redirect,'manual');assert.notEqual(options.headers.Authorization,'Bearer opaque-fixture-user-token');assert.equal(Object.keys(options.headers).includes('Cookie'),false);last={...options};const out=await httpRequest(root+'/mcp',{method:'POST',headers:{...options.headers,Host:'backend.example.test'}},options.body);return new Response(out.bytes.length?out.bytes:null,{status:out.status,headers:out.headers});}});
const init=await dispatch(req(rpc('initialize',{protocolVersion:'2025-11-25'})),claims());assert.equal(init.status,200);assert.equal((await init.json()).result.protocolVersion,'2025-11-25');const tools=await dispatch(req(rpc('tools/list')),claims());assert.deepEqual((await tools.json()).result.tools.map(x=>x.name),BRIDGE_TOOLS);const result=await dispatch(req(rpc('tools/call',{name:'resolve_site',arguments:{site:'stage.example.test'}}),{Cookie:'never-forward'}),claims());assert.equal(result.status,200);assert.equal((await result.json()).result.structuredContent.fixture,true);assert.equal(calls,1);const replay=await httpRequest(root+'/mcp',{method:'POST',headers:{...last.headers,Host:'backend.example.test'}},last.body);assert.equal(replay.status,400);assert.equal(calls,1);const direct=await httpRequest(root+'/mcp',{method:'POST',headers:{Host:'backend.example.test',Authorization:'Bearer opaque-fixture-user-token','Content-Type':'application/json',Accept:'application/json, text/event-stream'}},rpc('tools/list'));assert.equal(direct.status,401);const meta=await httpRequest(root+'/.well-known/oauth-protected-resource/mcp',{headers:{Host:'backend.example.test'}});assert.equal(meta.status,404);assert.equal(calls,1);});
test('explicit trusted resource required even if enabled in environment',()=>{assert.throws(()=>rawResourcePolicy(base));assert.throws(()=>rawResourcePolicy(base,'https://bad.example.test/mcp'));assert.throws(()=>rawResourcePolicy({...base,HMP_HOSTING_RESOURCE:'http://bad.example.test/mcp'},'http://bad.example.test/mcp'));assert.throws(()=>rawResourcePolicy({...base,MCP_SERVER_URL:'https://wordpress.example.test/mcp?x=1'},staging));});

// Older workerd does not implement redirect:error. Manual handling must deny every 3xx.
test('gateway never follows redirect responses or exposes their Location',async()=>{for(const status of [301,302,303,304,307,308]){for(const hasLocation of [false,true]){let calls=0;const dispatch=createGatewayHandler({config,key,forward:async(url,options)=>{calls++;assert.equal(url,BACK+'/mcp');assert.equal(options.redirect,'manual');return new Response(null,{status,headers:{'Content-Type':'application/json',...(hasLocation?{Location:'https://other.example.test/mcp'}:{})}});}});const result=await dispatch(req(rpc('tools/list')),claims());assert.equal(result.status,502);assert.equal(result.headers.get('location'),null);assert.deepEqual(await result.json(),{error:'UPSTREAM_UNVERIFIED'});assert.equal(calls,1);}}});

test('signed gateway to actual HTTP backend returns all account-wide inventory pages without forwarding writes',async t=>{
 const all=Array.from({length:222},(_,i)=>({domain:'site-'+String(i+1).padStart(3,'0')+'.example.test',order_id:1+i%7,is_enabled:true,username:'fixture'+i,root_directory:'/home/fixture'+i+'/public_html',website_type:'wordpress'}));
 const providerCalls=[];
 const provider=new HostingerProvider({token:'synthetic-provider-token',inventoryScope:'all-accessible',request:async(raw,opts)=>{
  const u=new URL(raw);providerCalls.push(u.pathname);assert.equal(u.origin,'https://developers.hostinger.com');assert.equal(opts.method,'GET');assert.equal(u.searchParams.has('order_id'),false);
  const rows=u.pathname.includes('/agency-hosting/')?[]:all,p=Number(u.searchParams.get('page'));
  return {data:rows.slice((p-1)*100,p*100),meta:{total:rows.length,current_page:p}};
 }});
 const c=configure({...bridgeEnv,HMP_INVENTORY_SCOPE:'all-accessible',HMP_ALLOWED_ORDERS:'[]'});
 c.invoke=handler({provider,storage:{},policies:new Map()});
 const server=createServer(c);server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(()=>new Promise(r=>server.close(r)));
 const local='http://127.0.0.1:'+server.address().port;
 let forwarded=0;
 const dispatch=createGatewayHandler({config,key,forward:async(url,opts)=>{
  assert.equal(url,BACK+'/mcp');assert.equal(opts.redirect,'manual');assert.notEqual(opts.headers.Authorization,'Bearer opaque-fixture-user-token');assert.equal(Object.keys(opts.headers).includes('Cookie'),false);forwarded++;
  const out=await httpRequest(local+'/mcp',{method:'POST',headers:{...opts.headers,Host:'backend.example.test'}},opts.body);
  return new Response(out.bytes.length?out.bytes:null,{status:out.status,headers:out.headers});
 }});
 const seen=[];let cursor=null;
 for(let page=0;page<3;page++){
  const r=await dispatch(req(rpc('tools/call',{name:'list_websites',arguments:cursor?{cursor}:{}}),{Cookie:'never-forward'}),claims());
  assert.equal(r.status,200);
  const result=(await r.json()).result;
  assert.notEqual(result.isError,true);assert.equal(result.structuredContent.total,222);
  seen.push(...result.structuredContent.matches);cursor=result.structuredContent.next_cursor;
 }
 assert.equal(cursor,null);assert.equal(seen.length,222);assert.equal(new Set(seen.map(x=>x.site)).size,222);assert.equal(new Set(seen.map(x=>x.hosting_order)).size,7);
 assert.equal(forwarded,3);assert.equal(providerCalls.length,12);
 assert.equal((await dispatch(req(rpc('tools/call',{name:'clear_staging_cache',arguments:{site:all[0].domain}})),claims())).status,400);
 assert.equal((await dispatch(req(rpc('tools/call',{name:'list_websites'})),claims({scope:['sites:read']}))).status,403);
 assert.equal(forwarded,3);assert.equal(providerCalls.length,12);
});
