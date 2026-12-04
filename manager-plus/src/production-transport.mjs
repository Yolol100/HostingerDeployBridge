import {createPrivateKey,createPublicKey,sign,verify,randomUUID} from 'node:crypto';
import {GateError,need,obj,domain,relative,sha,safeUrl,httpsBytes} from './security.mjs';

export const PRODUCTION_PATH='/v1/production';
const MAX_BODY=256*1024,MAX_RESPONSE=2*1024*1024,TTL=30;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const SUBJECT=/^[A-Za-z0-9_.:@-]{1,128}$/;
const KID=/^[A-Za-z0-9_-]{1,64}$/;
const ACTIONS=Object.freeze([
 'production_preflight','production_read_exact_text','production_inspect_directory','production_state_probe_begin','production_state_probe_verify',
 'production_file_plan_status','production_directory_plan_status',
 'production_prepare_attachment','production_prepare_text','production_prepare_delete',
 'production_prepare_move','production_prepare_directory','production_apply_file_plan',
 'production_rollback_file_plan','production_apply_directory_plan','production_rollback_directory_plan'
]);
const mutating=action=>/^production_(apply|rollback)_/.test(action);
const json=value=>Buffer.from(JSON.stringify(value),'utf8');
const base64=value=>json(value).toString('base64url');
const clock=()=>Math.floor(Date.now()/1000);
function decode(value){
  need(typeof value==='string'&&value.length<=16384&&/^[A-Za-z0-9_-]+$/.test(value),'INVALID_WORKER_ASSERTION');
  const bytes=Buffer.from(value,'base64url');need(bytes.toString('base64url')===value,'INVALID_WORKER_ASSERTION');
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{throw new GateError('INVALID_WORKER_ASSERTION')}
}
function parse(bytes,limit){
  need(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=limit,'INVALID_WORKER_BODY');
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{throw new GateError('INVALID_WORKER_BODY')}
}
function endpoint(raw){
  let u;try{u=new URL(raw)}catch{throw new GateError('INVALID_WORKER_ENDPOINT')}
  safeUrl(raw,[u.hostname],false);
  need(u.pathname===PRODUCTION_PATH&&u.href===raw,'INVALID_WORKER_ENDPOINT');return u;
}
function issuerUrl(raw){
  let u;try{u=new URL(raw)}catch{throw new GateError('INVALID_WORKER_ISSUER')}
  safeUrl(raw,[u.hostname],false);
  need(u.pathname==='/'&&u.href===raw,'INVALID_WORKER_ISSUER');return raw;
}
function owner(actor){
  need(typeof actor?.subject==='string'&&SUBJECT.test(actor.subject)&&actor.scopes instanceof Set&&actor.scopes.has('hosting:read')&&actor.scopes.has('hosting:production'),'PRODUCTION_AUTHORIZATION_REQUIRED');
  return actor.subject;
}
function keyOf(jwk,privatePart){
  need(jwk?.kty==='RSA'&&Object.hasOwn(jwk,'d')===privatePart,'INVALID_WORKER_KEY');
  let key;try{key=privatePart?createPrivateKey({key:jwk,format:'jwk'}):createPublicKey({key:jwk,format:'jwk'})}catch{throw new GateError('INVALID_WORKER_KEY')}
  need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048,'INVALID_WORKER_KEY');return key;
}
function subjects(values){
  need(Array.isArray(values)&&values.length>=1&&values.length<=100&&values.every(x=>typeof x==='string'&&SUBJECT.test(x))&&new Set(values).size===values.length,'INVALID_WORKER_SUBJECTS');
  return new Set(values);
}
function requestPayload(action,args,id){
  need(ACTIONS.includes(action)&&typeof id==='string'&&UUID.test(id),'UNKNOWN_PRODUCTION_ACTION');
  need(args&&typeof args==='object'&&!Array.isArray(args),'INVALID_ARGUMENTS');
  domain(args.site);relative(args.path);
  if(Object.hasOwn(args,'destination'))relative(args.destination);
  return {id,action,args};
}
function safeError(error){
  return error instanceof GateError&&/^[A-Z0-9_]{1,100}$/.test(error.code)?error.code:'PRODUCTION_WORKER_FAILED';
}
function receiptHeader({key,kid,issuer,audience,subject,body,id,now}){
  const t=now();need(Number.isSafeInteger(t),'INVALID_WORKER_CLOCK');
  const h=base64({alg:'RS256',typ:'hmp-production-worker+jwt',kid});
  const p=base64({iss:issuer,aud:audience,sub:subject,scope:'hosting:production:dispatch',method:'POST',path:PRODUCTION_PATH,body_sha256:sha(body),iat:t,exp:t+TTL,jti:id});
  return 'Bearer '+h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),key).toString('base64url');
}

// A fixed site-to-worker registry. Endpoints and authorized subjects are
// deployment configuration, never accepted from an MCP tool call.
export function createProductionTransport({issuer,privateJwk,kid,routes,request=httpsBytes,now=clock}){
  issuerUrl(issuer);need(typeof kid==='string'&&KID.test(kid)&&typeof request==='function'&&Array.isArray(routes)&&routes.length>=1&&routes.length<=1000,'INVALID_WORKER_ROUTING');
  const key=keyOf(privateJwk,true),registry=new Map();
  for(const route of routes){
    obj(route,['site','endpoint','subjects']);
    domain(route.site);const url=endpoint(route.endpoint);
    need(!registry.has(route.site),'AMBIGUOUS_WORKER_ROUTE');
    registry.set(route.site,{url,subjects:subjects(route.subjects)});
  }
  return async function dispatch(action,args,actor){
    const subject=owner(actor),id=randomUUID(),payload=requestPayload(action,args,id),route=registry.get(args.site);
    need(route?.subjects.has(subject),'WORKER_SITE_NOT_AUTHORIZED');
    const body=json(payload);need(body.length<=MAX_BODY,'WORKER_BODY_TOO_LARGE');
    const authorization=receiptHeader({key,kid,issuer,audience:route.url.href,subject,body,id,now});
    let data;
    try{
      const bytes=await request(route.url.href,{hosts:[route.url.hostname],method:'POST',headers:{Authorization:authorization,'Content-Type':'application/json','Content-Length':String(body.length)},body,limit:MAX_RESPONSE,timeout:25000,statuses:[200]});
      data=parse(bytes,MAX_RESPONSE);
      need(data?.id===id&&typeof data.ok==='boolean','WORKER_RESPONSE_MISMATCH');
      if(data.ok)obj(data,['id','ok','result']);
      else{obj(data,['id','ok','error']);need(typeof data.error==='string'&&/^[A-Z0-9_]{1,100}$/.test(data.error),'INVALID_WORKER_RESPONSE')}
    }catch(error){
      // A lost or invalid response does not establish whether a write ran.
      // Never retry a mutation automatically; query its exact plan status.
      throw new GateError(mutating(action)?'PRODUCTION_TRANSPORT_UNCERTAIN_CHECK_PLAN_STATUS':action==='production_state_probe_begin'?'PRIVATE_STATE_PROBE_OUTCOME_UNCERTAIN':safeError(error));
    }
    if(!data.ok)throw new GateError(data.error);
    return data.result;
  };
}

// Worker assertion verification. Transport and owner-approval signatures use
// different keys and token types. A valid transport assertion is NOT approval
// to modify a file. Durable nonce consumption is mandatory.
export function createProductionWorkerVerifier({issuer,audience,publicJwk,kid,allowedSites,consume,now=clock}){
  issuerUrl(issuer);endpoint(audience);
  need(typeof kid==='string'&&KID.test(kid)&&typeof consume==='function'&&Array.isArray(allowedSites)&&allowedSites.length>=1&&allowedSites.length<=1000,'INVALID_WORKER_AUTH_CONFIG');
  const key=keyOf(publicJwk,false),allowed=new Map();
  for(const row of allowedSites){
    obj(row,['site','subjects']);domain(row.site);need(!allowed.has(row.site),'AMBIGUOUS_WORKER_SITE');
    allowed.set(row.site,subjects(row.subjects));
  }
  return async function authenticate(header,body){
    need(typeof header==='string'&&header.length<=16384&&/^Bearer [A-Za-z0-9_.-]+$/.test(header),'WORKER_AUTH_REQUIRED');
    const receipt=header.slice(7),parts=receipt.split('.');need(parts.length===3,'INVALID_WORKER_ASSERTION');
    const [h,p,s]=parts,meta=decode(h),claims=decode(p),sig=Buffer.from(s,'base64url');
    obj(meta,['alg','typ','kid']);
    need(meta.alg==='RS256'&&meta.typ==='hmp-production-worker+jwt'&&meta.kid===kid&&sig.toString('base64url')===s&&verify('RSA-SHA256',Buffer.from(h+'.'+p),key,sig),'INVALID_WORKER_SIGNATURE');
    obj(claims,['iss','aud','sub','scope','method','path','body_sha256','iat','exp','jti']);
    const t=now();
    need(Number.isSafeInteger(t)&&claims.iss===issuer&&claims.aud===audience&&typeof claims.sub==='string'&&SUBJECT.test(claims.sub)&&claims.scope==='hosting:production:dispatch'&&claims.method==='POST'&&claims.path===PRODUCTION_PATH&&claims.body_sha256===sha(body)&&Number.isSafeInteger(claims.iat)&&Number.isSafeInteger(claims.exp)&&claims.iat<=t+5&&claims.iat>=t-TTL&&claims.exp>t&&claims.exp>claims.iat&&claims.exp<=claims.iat+TTL&&typeof claims.jti==='string'&&UUID.test(claims.jti),'WORKER_ASSERTION_POLICY_REJECTED');
    const payload=parse(body,MAX_BODY);obj(payload,['id','action','args']);
    requestPayload(payload.action,payload.args,payload.id);
    need(payload.id===claims.jti&&allowed.get(payload.args.site)?.has(claims.sub),'WORKER_SITE_NOT_AUTHORIZED');
    need(await consume({id:claims.jti,expiresAt:claims.exp,receiptSha256:sha(Buffer.from(receipt))})===true,'WORKER_REQUEST_REPLAY_OR_STORAGE_FAILURE');
    return {payload,actor:{subject:claims.sub,scopes:new Set(['hosting:read','hosting:production'])}};
  };
}
function send(res,status,value){
  const body=json(value);
  const safe=body.length<=MAX_RESPONSE?body:json({error:'WORKER_RESPONSE_TOO_LARGE'});
  res.writeHead(body.length<=MAX_RESPONSE?status:503,{'Content-Type':'application/json; charset=utf-8','Content-Length':String(safe.length),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
  res.end(safe);
}
async function readBody(req){
  let n=0;const chunks=[];
  const len=req.headers['content-length'];
  need(typeof len==='string'&&/^[0-9]+$/.test(len)&&Number(len)>0&&Number(len)<=MAX_BODY,'INVALID_WORKER_BODY_SIZE');
  for await(const chunk of req){n+=chunk.length;need(n<=MAX_BODY&&n<=Number(len),'WORKER_BODY_TOO_LARGE');chunks.push(chunk)}
  need(n===Number(len),'INCOMPLETE_WORKER_BODY');
  return Buffer.concat(chunks);
}
// Dedicated, opt-in handler for a future HTTPS worker. It is not registered
// in the existing public Manager Plus server or OAuth issuer.
export function createProductionWorkerHandler({audience,authenticate,dispatch}){
  const url=endpoint(audience);
  need(typeof authenticate==='function'&&typeof dispatch==='function','PRODUCTION_SERVICE_NOT_CONFIGURED');
  return async function handle(req,res){
    if(req.url!==PRODUCTION_PATH||req.method!=='POST')return send(res,404,{error:'NOT_FOUND'});
    if(req.headers.host!==url.host||req.headers['content-type']!=='application/json'||req.headers['content-encoding']!==undefined||req.headers['transfer-encoding']!==undefined)return send(res,400,{error:'INVALID_WORKER_REQUEST'});
    if(typeof req.headers.authorization!=='string')return send(res,401,{error:'WORKER_AUTH_REQUIRED'});
    let verified;
    try{verified=await authenticate(req.headers.authorization,await readBody(req))}
    catch{return send(res,401,{error:'WORKER_AUTH_REJECTED'})}
    const {payload,actor}=verified;
    try{const result=await dispatch(payload.action,payload.args,actor);need(result!==undefined,'INVALID_WORKER_RESULT');return send(res,200,{id:payload.id,ok:true,result})}
    catch(error){return send(res,200,{id:payload.id,ok:false,error:safeError(error)})}
  };
}
