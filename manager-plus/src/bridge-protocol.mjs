// Internal, short-lived signed assertions. Not an OAuth issuer or a token-exchange endpoint.
// No user OAuth token is ever sent to the Hostinger runtime.
const enc = new TextEncoder();
export const BRIDGE_SCOPE = 'hosting:read';
export const BRIDGE_TTL = 30;
export const MAX_RPC_BODY = 256 * 1024;
export const BRIDGE_TOOLS = Object.freeze(['list_websites','list_subdomains','resolve_site','list_files','read_preview','inspect_attachment']);
export const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
export const utf8 = value => enc.encode(value);
export const hex = bytes => Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
export const digest = async bytes => hex(await crypto.subtle.digest('SHA-256', bytes));
export function validOrigin(value) {
  if(typeof value!=='string')throw Error('INVALID_ORIGIN');
  const u=new URL(value);
  if(u.protocol!=='https:'||u.origin!==value||u.username||u.password||u.port||!/^([a-z0-9-]+\.)+[a-z0-9-]+$/.test(u.hostname)||/^\d+(\.\d+){3}$/.test(u.hostname))throw Error('INVALID_ORIGIN');
  return u.origin;
}
export function parseReadOnlyRpc(bytes){
  if(!(bytes instanceof Uint8Array)||bytes.byteLength>MAX_RPC_BODY)throw Error('BODY_TOO_LARGE');
  let msg;try{msg=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{throw Error('INVALID_JSON');}
  if(!msg||typeof msg!=='object'||Array.isArray(msg)||msg.jsonrpc!=='2.0'||typeof msg.method!=='string')throw Error('INVALID_RPC');
  const hasId=Object.hasOwn(msg,'id');
  if(hasId&&!(typeof msg.id==='string'||typeof msg.id==='number'&&Number.isSafeInteger(msg.id)))throw Error('INVALID_RPC_ID');
  if(msg.method==='notifications/initialized'&&!hasId)return msg;
  if(!hasId||!['initialize','ping','tools/list','tools/call'].includes(msg.method))throw Error('METHOD_NOT_ALLOWED');
  if(msg.method==='tools/call'&&(!msg.params||!BRIDGE_TOOLS.includes(msg.params.name)))throw Error('READ_ONLY_TOOL_REQUIRED');
  return msg;
}
export function authorizedPrincipal(auth,props,config){
  if(!auth||auth.audience!==config.resource||!props||props.tenantId!==config.tenant||props.userId!==config.subject||auth.userId!==config.subject||!Array.isArray(auth.scope)||!auth.scope.includes(BRIDGE_SCOPE)||auth.scope.some(s=>![BRIDGE_SCOPE,'offline_access'].includes(s)))throw Error('ACCESS_DENIED');
  const now=Math.floor(Date.now()/1000);
  if(!Number.isSafeInteger(auth.expiresAt)||auth.expiresAt<=now)throw Error('ACCESS_DENIED');
  return {subject:config.subject,expiresAt:auth.expiresAt};
}
export async function makeAssertion({issuer,backend,subject,expiresAt,bytes,key,kid,now=Math.floor(Date.now()/1000),nonce=crypto.randomUUID()}){
  validOrigin(issuer);validOrigin(backend);parseReadOnlyRpc(bytes);
  if(typeof subject!=='string'||!subject||!Number.isSafeInteger(expiresAt)||expiresAt<=now||typeof kid!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(kid))throw Error('INVALID_ASSERTION_CONFIG');
  const meta={alg:'RS256',typ:'hmp-bridge+jwt',kid};
  const claims={iss:issuer,aud:backend+'/mcp',sub:subject,scope:BRIDGE_SCOPE,iat:now,exp:Math.min(now+BRIDGE_TTL,expiresAt),jti:nonce,method:'POST',path:'/mcp',body_sha256:await digest(bytes)};
  const input=b64url(utf8(JSON.stringify(meta)))+'.'+b64url(utf8(JSON.stringify(claims)));
  const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,utf8(input));
  return 'Bearer '+input+'.'+b64url(sig);
}
