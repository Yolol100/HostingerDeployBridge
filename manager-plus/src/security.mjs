import {createHash, createPublicKey, verify} from 'node:crypto';
import https from 'node:https';
import {lookup} from 'node:dns/promises';
import {isIP} from 'node:net';

export class GateError extends Error {
  constructor(code) { super(code); this.name = 'GateError'; this.code = code; }
}
export function need(condition, code) { if (!condition) throw new GateError(code); }
export const sha = b => createHash('sha256').update(b).digest('hex');
export const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export function domain(v) { need(typeof v === 'string' && DOMAIN.test(v), 'INVALID_DOMAIN'); return v; }
export function obj(v, keys, optional = []) {
  need(v && typeof v === 'object' && !Array.isArray(v) && keys.every(k => Object.hasOwn(v,k)) && Object.keys(v).every(k => keys.includes(k) || optional.includes(k)), 'INVALID_ARGUMENTS'); return v;
}
const PROTECTED = new Set(['wp-config.php','wp-config-sample.php','config.php','settings.php','configuration.php','credentials.json','secrets.json','passwd','shadow','id_rsa','id_ed25519','vendor','node_modules','backups','backup','private-state']);
export function relative(v, allowEmpty = false) {
  if (allowEmpty && v === '') return '';
  need(typeof v === 'string' && v.length <= 512 && v.length > 0, 'INVALID_PATH');
  const parts = v.split('/');
  need(parts.every(p => /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(p) && !PROTECTED.has(p.toLowerCase()) && !/\.(pem|key|p12|pfx|sql|bak|zip|tar|gz|log)$/i.test(p)), 'PROTECTED_OR_UNSAFE_PATH');
  return v;
}
export function filePath(v) {
  relative(v); need(/\.(php|css|js|mjs|html|htm|json|txt|md|png|jpg|jpeg|webp|avif|gif|woff2?)$/i.test(v), 'UNSUPPORTED_FILE_TYPE'); return v;
}
export function publicIPv4(ip) {
  if (isIP(ip) !== 4) return false;
  const [a,b,c] = ip.split('.').map(Number);
  return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&(b===0||b===168||b===88&&c===99))||(a===198&&(b===18||b===19||b===51&&c===100))||(a===203&&b===0&&c===113));
}
export function safeUrl(raw, allowedHosts, allowQuery = true) {
  need(typeof raw === 'string' && raw.length <= 8192 && !/[\u0000-\u0020\u007f\\]/.test(raw), 'INVALID_URL');
  let u; try {u = new URL(raw);} catch {throw new GateError('INVALID_URL');}
  need(u.protocol==='https:' && !u.username && !u.password && !u.hash && (!u.port || u.port==='443') && !isIP(u.hostname) && DOMAIN.test(u.hostname) && allowedHosts.includes(u.hostname) && (allowQuery || !u.search), 'UNAPPROVED_HTTPS_ORIGIN');
  return u;
}
// Inspection only. Count and classify, never return any part of the supplied URL.
export function attachmentLinkDiagnostic(raw, allowedHosts) {
  const blocked = {link_format:'invalid', host_class:'unavailable', configured_origin:false};
  if (typeof raw !== 'string' || raw.length > 8192 || /[\u0000-\u0020\u007f\\]/.test(raw)) return blocked;
  let u; try {u = new URL(raw);} catch {return blocked;}
  const host = u.hostname;
  const host_class = host === 'files.oaiusercontent.com' ? 'openai_files' :
    host.endsWith('.oaiusercontent.com') ? 'other_openai_file_domain' :
    isIP(host) || /^\[.*\]$/.test(host) ? 'ip_literal' :
    DOMAIN.test(host) ? 'other_domain' : 'not_public_name';
  const link_format = u.protocol !== 'https:' ? 'not_https' :
    u.username || u.password ? 'has_credentials' :
    u.hash ? 'has_fragment' : u.port && u.port !== '443' ? 'nonstandard_port' :
    !DOMAIN.test(host) || isIP(host) ? 'invalid_host' : 'https';
  return {link_format,host_class,configured_origin:link_format==='https' && allowedHosts.includes(host)};
}
// HTTP Retry-After can be delta seconds or an HTTP date. No automatic replay.
export function hostingerRetryAfterMs(value,now=Date.now()){
 if(typeof value!=='string')return 60000;
 const decimal=/^\d{1,9}$/.test(value);
 const timestamp=decimal?null:/^[A-Za-z]{3}, /.test(value)?Date.parse(value):NaN;
 const delay=decimal?Number(value)*1000:timestamp-now;
 return Number.isSafeInteger(delay)?Math.max(1000,delay):60000;
}
// A single pinned public IPv4 lookup, with TLS hostname verification. No redirects,
// proxy environment inheritance, arbitrary outbound headers or URL logging.
export async function httpsBytes(raw, {hosts, method='GET', headers={}, body, limit=2*1024*1024, timeout=15000, statuses=[200]}={}) {
  const u = safeUrl(raw, hosts);
  let dnsTimer;
  const addresses = await Promise.race([lookup(u.hostname,{family:4,all:true}),new Promise((_,reject)=>{dnsTimer=setTimeout(()=>reject(new GateError('DNS_TIMEOUT')),Math.min(timeout,5000));})]).finally(()=>clearTimeout(dnsTimer));
  need(addresses.length && addresses.every(a=>publicIPv4(a.address)), 'UNSAFE_DNS');
  const ip=addresses[0].address;
  return new Promise((resolve,reject)=>{
    let done=false;
    const finish=(e,v)=>{if(done)return;done=true;clearTimeout(timer);if(e)reject(e);else resolve(v);};
    const req=https.request(u,{method,headers,agent:false,servername:u.hostname,family:4,lookup:(_h,o,cb)=>o?.all?cb(null,[{address:ip,family:4}]):cb(null,ip,4)},res=>{
      if(!statuses.includes(res.statusCode)){
       const error=new GateError('UPSTREAM_HTTP_'+res.statusCode);
       if(res.statusCode===429)error.retryAfterMs=hostingerRetryAfterMs(res.headers['retry-after']);
       res.destroy();finish(error);return;
      }
      let n=0;const chunks=[];const length=res.headers['content-length'];
      if(length!==undefined && (!/^\d+$/.test(length)||Number(length)>limit)){res.destroy();finish(new GateError('RESPONSE_TOO_LARGE'));return;}
      res.on('data',c=>{n+=c.length;if(n>limit){res.destroy();finish(new GateError('RESPONSE_TOO_LARGE'));}else chunks.push(c);});
      res.on('end',()=>{if(length!==undefined&&n!==Number(length))finish(new GateError('INCOMPLETE_RESPONSE'));else finish(null,Buffer.concat(chunks));});
      res.on('error',()=>finish(new GateError('UPSTREAM_RESPONSE_ERROR')));
      res.on('aborted',()=>finish(new GateError('INCOMPLETE_RESPONSE')));
    });
    const timer=setTimeout(()=>{req.destroy();finish(new GateError('UPSTREAM_TIMEOUT'));},timeout);
    req.on('error',()=>finish(new GateError('UPSTREAM_CONNECTION_ERROR')));
    req.end(body);
  });
}
export async function jsonRequest(url, options) {
  const b=await httpsBytes(url,options);
  if(!b.length)return null;
  try{return JSON.parse(b.toString('utf8'));}catch{throw new GateError('INVALID_UPSTREAM_JSON');}
}
function parseSegment(s) {
  need(typeof s==='string' && /^[A-Za-z0-9_-]+$/.test(s), 'INVALID_TOKEN');
  const b=Buffer.from(s,'base64url');need(b.toString('base64url')===s,'INVALID_TOKEN');
  try{return JSON.parse(b.toString('utf8'));}catch{throw new GateError('INVALID_TOKEN');}
}
export function createVerifier({issuer, audience, allowedSubjects, jwksUrl, fetchJwks, now=()=>Math.floor(Date.now()/1000)}) {
  const issuerHost=new URL(issuer).hostname;safeUrl(issuer,[issuerHost],false);
  const jwksHost=new URL(jwksUrl).hostname;safeUrl(jwksUrl,[jwksHost],false);
  need(Array.isArray(allowedSubjects)&&allowedSubjects.length&&allowedSubjects.every(s=>typeof s==='string'&&s.length>0&&s.length<=512),'INVALID_SUBJECT_ALLOWLIST');
  let cache=null,until=0,pending=null;
  async function keys(){
    if(cache&&now()<until)return cache;
    if(!pending)pending=(async()=>{const j=await (fetchJwks?fetchJwks():jsonRequest(jwksUrl,{hosts:[jwksHost],limit:256*1024}));need(Array.isArray(j?.keys)&&j.keys.length<=50,'INVALID_JWKS');cache=j.keys;until=now()+120;return cache;})().finally(()=>{pending=null;});
    return pending;
  }
  return async function authenticate(header){
    need(typeof header==='string'&&header.length<=16384&&/^Bearer [A-Za-z0-9_.-]+$/.test(header),'AUTH_REQUIRED');
    const token=header.slice(7),pieces=token.split('.');need(pieces.length===3,'INVALID_TOKEN');
    const [h,p,s]=pieces;const meta=parseSegment(h),claims=parseSegment(p);
    need(meta&&meta.alg==='RS256'&&typeof meta.kid==='string'&&meta.kid.length<=256&&!meta.crit&&!meta.jku&&!meta.x5u,'INVALID_TOKEN');
    const candidates=(await keys()).filter(k=>k.kid===meta.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig')&&(!k.key_ops||k.key_ops.includes('verify')));
    need(candidates.length===1&&/^[A-Za-z0-9_-]+$/.test(s),'INVALID_TOKEN');
    let key;try{key=createPublicKey({key:candidates[0],format:'jwk'});}catch{throw new GateError('INVALID_TOKEN_KEY');}
    need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048&&verify('RSA-SHA256',Buffer.from(h+'.'+p),key,Buffer.from(s,'base64url')),'INVALID_TOKEN_SIGNATURE');
    const t=now();
    need(claims&&claims.iss===issuer&&(claims.aud===audience||(Array.isArray(claims.aud)&&claims.aud.length===1&&claims.aud[0]===audience))&&Number.isInteger(claims.exp)&&claims.exp>t&&claims.exp<=t+86400&&(claims.nbf===undefined||Number.isInteger(claims.nbf)&&claims.nbf<=t)&&(claims.iat===undefined||Number.isInteger(claims.iat)&&claims.iat<=t+60)&&allowedSubjects.includes(claims.sub)&&typeof claims.scope==='string','TOKEN_POLICY_REJECTED');
    const scopes=new Set(claims.scope.split(/\s+/));need(scopes.has('hosting:read'),'INSUFFICIENT_SCOPE');
    return {subject:claims.sub,scopes};
  };
}
