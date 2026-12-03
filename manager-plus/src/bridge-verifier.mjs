import {createPublicKey,verify,timingSafeEqual} from 'node:crypto';
import {need,GateError,sha} from './security.mjs';
import {BRIDGE_TTL,BRIDGE_SCOPE,parseReadOnlyRpc,validOrigin} from './bridge-protocol.mjs';
function decoded(s){need(typeof s==='string'&&/^[A-Za-z0-9_-]+$/.test(s),'INVALID_BRIDGE_ASSERTION');const b=Buffer.from(s,'base64url');need(b.toString('base64url')===s,'INVALID_BRIDGE_ASSERTION');try{return JSON.parse(b.toString('utf8'));}catch{throw new GateError('INVALID_BRIDGE_ASSERTION');}}
export function createBridgeVerifier({issuer,backend,subject,publicJwk,kid,now=()=>Math.floor(Date.now()/1000),maxReplay=4096}){
  validOrigin(issuer);validOrigin(backend);
  need(typeof subject==='string'&&subject.length>0&&subject.length<=128&&/^[A-Za-z0-9_-]{1,64}$/.test(kid??'')&&publicJwk?.kty==='RSA'&&!Object.hasOwn(publicJwk,'d'),'INVALID_BRIDGE_CONFIG');
  const key=createPublicKey({key:publicJwk,format:'jwk'});need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048,'INVALID_BRIDGE_KEY');
  const consumed=new Map();
  async function authenticate(header){
    need(typeof header==='string'&&header.length<=8192&&/^Bearer [A-Za-z0-9_.-]+$/.test(header),'AUTH_REQUIRED');
    const parts=header.slice(7).split('.');need(parts.length===3,'INVALID_BRIDGE_ASSERTION');
    const [h,p,s]=parts;const m=decoded(h),c=decoded(p);const sig=Buffer.from(s,'base64url');
    need(m?.alg==='RS256'&&m.typ==='hmp-bridge+jwt'&&m.kid===kid&&Object.keys(m).length===3&&sig.toString('base64url')===s&&verify('RSA-SHA256',Buffer.from(h+'.'+p),key,sig),'INVALID_BRIDGE_SIGNATURE');
    const t=now();
    need(c?.iss===issuer&&c.aud===backend+'/mcp'&&c.sub===subject&&c.scope===BRIDGE_SCOPE&&c.method==='POST'&&c.path==='/mcp'&&Number.isSafeInteger(c.iat)&&Number.isSafeInteger(c.exp)&&c.iat<=t+5&&c.iat>=t-BRIDGE_TTL&&c.exp>t&&c.exp>c.iat&&c.exp<=c.iat+BRIDGE_TTL&&/^[a-f0-9]{64}$/.test(c.body_sha256??'')&&/^[a-f0-9-]{36}$/.test(c.jti??''),'BRIDGE_POLICY_REJECTED');
    return {subject,scopes:new Set([BRIDGE_SCOPE]),assertion:c};
  }
  async function validateMessage(actor,raw,req){
    const c=actor?.assertion,t=now();need(c&&req.method==='POST'&&req.url==='/mcp'&&c.exp>t,'INVALID_BRIDGE_REQUEST');
    need(timingSafeEqual(Buffer.from(sha(raw),'hex'),Buffer.from(c.body_sha256,'hex')),'BRIDGE_BODY_MISMATCH');
    try{parseReadOnlyRpc(raw);}catch{throw new GateError('READ_ONLY_RPC_REQUIRED');}
    for(const [id,exp] of consumed)if(exp<=t)consumed.delete(id);
    need(!consumed.has(c.jti)&&consumed.size<maxReplay,'BRIDGE_REPLAY_OR_CAPACITY');
    consumed.set(c.jti,c.exp);
  }
  return {authenticate,validateMessage};
}
