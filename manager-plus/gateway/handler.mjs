import {authorizedPrincipal,BRIDGE_SCOPE,MAX_RPC_BODY,makeAssertion,parseReadOnlyRpc,validOrigin} from '../src/bridge-protocol.mjs';
const LIMIT=2*1024*1024;
const common={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
const json=(status,payload)=>new Response(JSON.stringify(payload),{status,headers:{...common,'Content-Type':'application/json; charset=utf-8'}});
export async function boundedBody(response,limit){
 const declared=response.headers.get('content-length');
 if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>limit))throw Error('BODY_TOO_LARGE');
 if(!response.body)throw Error('BODY_REQUIRED');
 const reader=response.body.getReader();let total=0;const chunks=[];
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit)throw Error('BODY_TOO_LARGE');chunks.push(value);}if(declared!==null&&Number(declared)!==total)throw Error('INCOMPLETE_BODY');}
 catch(e){try{await reader.cancel();}catch{}throw e;}finally{reader.releaseLock();}
 const bytes=new Uint8Array(total);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.byteLength;}return bytes;
}
export function gatewayConfig(env){
 const resource=env.HMP_MCP_RESOURCE,issuer=env.HMP_AUTH_ISSUER;
 const gateway=validOrigin(new URL(resource).origin),backend=validOrigin(env.HMP_BACKEND_ORIGIN);
 validOrigin(issuer);
 if(resource!==gateway+'/mcp'||backend===gateway||backend===issuer||!/^[-a-zA-Z0-9_]{3,80}$/.test(env.HMP_TENANT??'')||!/^\d{3,20}$/.test(env.HMP_SUBJECT??'')||!/^[-a-zA-Z0-9_]{1,64}$/.test(env.HMP_KEY_ID??''))throw Error('INVALID_GATEWAY_CONFIG');
 return {resource,issuer,gateway,backend,tenant:env.HMP_TENANT,subject:env.HMP_SUBJECT,kid:env.HMP_KEY_ID};
}
// Keep the native Worker fetch invocation bound to its global execution context.
export function createGatewayHandler({config,key,forward=(url,options)=>fetch(url,options)}){
 return async function dispatch(request,context){
  let principal;
  try{principal=authorizedPrincipal(context.auth,context.props,config);}catch{return json(403,{error:'ACCESS_DENIED'});}
  const url=new URL(request.url),origin=request.headers.get('origin');
  if(url.href!==config.resource||origin!==null&&origin!=='https://chatgpt.com')return json(403,{error:'INVALID_TARGET'});
  if(request.method!=='POST')return new Response(null,{status:405,headers:{...common,Allow:'POST'}});
  if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')??''))return json(415,{error:'JSON_REQUIRED'});
  const accept=request.headers.get('accept')??'';if(!accept.includes('application/json')||!accept.includes('text/event-stream'))return json(406,{error:'MCP_ACCEPT_HEADER_REQUIRED'});
  let bytes;
  try{bytes=await boundedBody(request,MAX_RPC_BODY);parseReadOnlyRpc(bytes);}catch(e){return json(e.message==='BODY_TOO_LARGE'?413:400,{error:'READ_ONLY_RPC_REQUIRED'});}
  try{
   const authorization=await makeAssertion({issuer:config.gateway,backend:config.backend,...principal,bytes,key,kid:config.kid});
   // Never forward the user's OAuth token, cookies, client-supplied routing headers,
   // or any authorization from the incoming request to Hostinger.
   const headers={'Authorization':authorization,'Accept':'application/json, text/event-stream','Content-Type':'application/json'};
   const version=request.headers.get('mcp-protocol-version');if(version){if(!['2025-03-26','2025-06-18','2025-11-25'].includes(version))return json(400,{error:'INVALID_PROTOCOL_VERSION'});headers['MCP-Protocol-Version']=version;}
   const result=await forward(config.backend+'/mcp',{method:'POST',headers,body:bytes,redirect:'manual',signal:AbortSignal.timeout(20000)});
   // Compatible with the pinned Worker runtime: never follow a redirect, even
   // when Location is absent. Do not forward an assertion to another origin.
   if(result.redirected||(result.status>=300&&result.status<400)){
    try{Promise.resolve(result.body?.cancel()).catch(()=>{});}catch{}
    return json(502,{error:'UPSTREAM_UNVERIFIED'});
   }
   if(result.status===202)return new Response(null,{status:202,headers:common});
   if(![200,400,403,404,405,406,413,415,429,503].includes(result.status)||!/^application\/json(?:\s*;|$)/i.test(result.headers.get('content-type')??''))return json(502,{error:'UPSTREAM_UNVERIFIED'});
   const output=await boundedBody(result,LIMIT);
   // The trusted backend is required to return JSON. Do not proxy upstream headers.
   JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(output));
   return new Response(output,{status:result.status,headers:{...common,'Content-Type':'application/json; charset=utf-8'}});
  }catch{return json(502,{error:'UPSTREAM_UNAVAILABLE'});}
 };
}
export async function importSigningKey(raw){
 const jwk=typeof raw==='string'?JSON.parse(raw):null;
 if(jwk?.kty!=='RSA'||typeof jwk.d!=='string'||typeof jwk.n!=='string')throw Error('SIGNING_KEY_REQUIRED');
 const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 if(key.algorithm.modulusLength<2048)throw Error('WEAK_SIGNING_KEY');return key;
}
