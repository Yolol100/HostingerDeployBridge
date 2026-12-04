import {createPublicKey,verify,randomUUID} from 'node:crypto';
import {GateError,need,obj,domain,sha,safeUrl} from './security.mjs';

const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const SUBJECT=/^[A-Za-z0-9_.:@-]{1,128}$/;
const SLUG=/^[A-Za-z0-9_-]{1,128}$/;
const WP='/api/hosting/v1/accounts/{username}/wordpress/{software}';
const clock=()=>Math.floor(Date.now()/1000);
const bool=v=>{need(typeof v==='boolean','INVALID_OFFICIAL_WRITE_INPUT');return v};
const slug=v=>{need(typeof v==='string'&&SLUG.test(v),'INVALID_OFFICIAL_PACKAGE');return v};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const equal=(a,b)=>canonical(a)===canonical(b);
function canonical(v){
  if(v===null||typeof v==='boolean'||typeof v==='string'||typeof v==='number'&&Number.isFinite(v))return JSON.stringify(v);
  if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';
  need(object(v),'INVALID_OFFICIAL_PLAN');
  return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';
}
export const officialPlanDigest=plan=>sha(Buffer.from(canonical(plan)));
function owner(actor){
  need(typeof actor?.subject==='string'&&SUBJECT.test(actor.subject)&&actor.scopes instanceof Set&&actor.scopes.has('hosting:read')&&actor.scopes.has('hosting:production'),'PRODUCTION_AUTHORIZATION_REQUIRED');
  return actor.subject;
}
const version=v=>{need(typeof v==='string'&&v.length>=1&&v.length<=128&&!/[\x00-\x1f\x7f]/.test(v),'INVALID_OFFICIAL_WRITE_BASELINE');return v};
function packages(rows){
  need(Array.isArray(rows)&&rows.length<=1000,'INVALID_OFFICIAL_WRITE_BASELINE');
  const seen=new Set();
  return rows.map(row=>{
    need(object(row)&&typeof row.name==='string'&&SLUG.test(row.name)&&['active','inactive'].includes(row.status)&&!seen.has(row.name),'INVALID_OFFICIAL_WRITE_BASELINE');
    seen.add(row.name);return {name:row.name,version:version(row.version),status:row.status};
  });
}
function toggle(read,write,route,off,on){
  return {read,write,method:'PATCH',route,destructive:true,params:{enabled:'boolean'},
    input:args=>{obj(args,['enabled']);return {enabled:bool(args.enabled)}},
    state:data=>{need(object(data)&&[off,on].includes(data.status),'INVALID_OFFICIAL_WRITE_BASELINE');return {enabled:data.status===on}},
    after:(_,input)=>({enabled:input.enabled}),call:input=>input};
}
function plugin(enabled){
  const action=enabled?'activate':'deactivate';
  return {read:'wordpress_plugins_list-installed',write:'wordpress_plugins_'+action,method:'POST',route:'/plugins/'+action,destructive:false,async:true,params:{plugin:'string'},
    input:args=>{obj(args,['plugin']);return {plugin:slug(args.plugin)}},
    state:(data,input)=>{const row=packages(data).find(x=>x.name===input.plugin);need(row,'OFFICIAL_PACKAGE_NOT_INSTALLED');return row},
    after:before=>({...before,status:enabled?'active':'inactive'}),call:input=>input};
}
const settingsKeys=['cache','cachelessMode','cdn','httpsRedirect'];
function hostingState(data,input,identity){
  need(object(data)&&data.domain===identity.site,'OFFICIAL_WRITE_SCOPE_MISMATCH');
  const {ssl,cdn,cache}=data;
  need(object(ssl)&&object(cdn)&&object(cache)&&![ssl,cdn,cache].some(v=>Object.hasOwn(v,'error'))&&['active','installing','waiting_for_retry','failed','expired','not_installed'].includes(ssl.status),'HOSTING_SETTINGS_BASELINE_UNKNOWN');
  need([ssl.is_https_redirect_enabled,cdn.is_enabled,cache.is_enabled,cache.is_cacheless_mode_enabled].every(v=>typeof v==='boolean'),'HOSTING_SETTINGS_BASELINE_UNKNOWN');
  if(input.setting==='httpsRedirect'&&input.enabled===true)need(ssl.status==='active','HOSTING_ACTIVE_SSL_REQUIRED');
  if(input.scope==='cdn')need(cdn.is_enabled===true,'HOSTING_CDN_NOT_ENABLED');
  return {ssl_status:ssl.status,httpsRedirect:ssl.is_https_redirect_enabled,cdn:cdn.is_enabled,cache:cache.is_enabled,cachelessMode:cache.is_cacheless_mode_enabled};
}
const policies=Object.freeze({
 hosting_settings:{
  read:'hosting_websites_get-settings',write:'hosting_websites_update-settings',customHandler:'handleHostingWebsitesUpdateSettings',destructive:true,async:true,
  required:['domain'],params:{domain:'string',cache:'boolean',cachelessMode:'boolean',cdn:'boolean',httpsRedirect:'boolean'},
  input:args=>{obj(args,['setting','enabled']);need(settingsKeys.includes(args.setting),'INVALID_HOSTING_SETTING');return {setting:args.setting,enabled:bool(args.enabled)}},
  state:hostingState,after:(before,input)=>({...before,[input.setting]:input.enabled}),call:input=>({[input.setting]:input.enabled}),
  acknowledge:(response,input,identity)=>object(response)&&response.domain===identity.site&&object(response.applied)&&equal(response.applied,{[input.setting]:input.enabled})&&response.failed===null&&Array.isArray(response.skipped)&&response.skipped.length===0
 },
 hosting_cache_purge:{
  read:'hosting_websites_get-settings',write:'hosting_cache_clear',customHandler:'handleHostingCacheClear',destructive:true,ackOnly:true,
  required:['domain'],params:{domain:'string',scope:'string',directory:'string'},
  input:args=>{obj(args,['scope']);need(['all','cdn'].includes(args.scope),'INVALID_HOSTING_CACHE_SCOPE');return {scope:args.scope}},
  state:hostingState,after:()=>null,call:input=>({scope:input.scope}),
  acknowledge:(response,input,identity)=>object(response)&&response.domain===identity.site&&response.cleared===input.scope&&response.directory===null&&Object.hasOwn(response,'response')&&response.response!==false&&(!object(response.response)||response.response.success!==false&&!Object.hasOwn(response.response,'error'))
 },
 maintenance:toggle('wordpress_maintenance_show-status','wordpress_maintenance_toggle','/maintenance/toggle','disabled','enabled'),
 object_cache:toggle('wordpress_object-cache_show-memcached-status','wordpress_object-cache_toggle-memcached','/memcached/toggle','inactive','active'),
 llmstxt: {read:'wordpress_ai-tools_show-option-status',write:'wordpress_ai-tools_set-option-status',method:'PATCH',route:'/hostinger-plugins/ai-option/status',destructive:true,params:{option:'string',enable:'boolean'},
    input:args=>{obj(args,['enabled']);return {enabled:bool(args.enabled)}},
    state:data=>{need(object(data)&&typeof data.is_llmstxt_enabled==='boolean','LLMSTXT_BASELINE_UNKNOWN');return {enabled:data.is_llmstxt_enabled}},
    after:(_,input)=>({enabled:input.enabled}),call:input=>({option:'llmstxt',enable:input.enabled})},
 plugin_activate:plugin(true),
 plugin_deactivate:plugin(false),
 theme_activate:{read:'wordpress_themes_list-installed',write:'wordpress_themes_activate',method:'POST',route:'/themes/activate',destructive:false,async:true,params:{theme:'string'},
  input:args=>{obj(args,['theme']);return {theme:slug(args.theme)}},
  state:(data,input)=>{
   const rows=packages(data),target=rows.find(x=>x.name===input.theme),active=rows.filter(x=>x.status==='active');
   need(target&&active.length===1,'INVALID_OFFICIAL_THEME_BASELINE');
   return {active:active[0].name,active_version:active[0].version,target:target.name,target_version:target.version};
  },
  after:before=>({...before,active:before.target,active_version:before.target_version}),call:input=>input},
 litespeed_purge:{read:'wordpress_litespeed-cache_show-lite-speed-status',write:'wordpress_litespeed-cache_purge-lite-speed',method:'POST',route:'/litespeed-cache/purge',destructive:true,ackOnly:true,params:{},
  input:args=>{obj(args,[]);return {}},
  state:data=>{need(object(data)&&data.is_installed===true&&data.is_active===true,'LITESPEED_NOT_ACTIVE');return {is_installed:true,is_active:true}},
  after:()=>null,call:()=>({})}
});
export function reviewedOfficialWrites(operations){
  return Object.entries(policies).filter(([,p])=>{
    const op=operations.find(x=>x.name===p.write),read=operations.find(x=>x.name===p.read);
    if(!op||op.hidden||op.internal||op.annotations?.readOnlyHint!==false||op.annotations?.destructiveHint!==p.destructive)return false;
    if(p.customHandler){
      if(op.custom!==true||op.handlerMethod!==p.customHandler||op.method!==''||op.path!=='')return false;
    }else if(op.custom||op.method!==p.method||op.path!==WP+p.route)return false;
    if(!read||read.hidden||read.internal||read.annotations?.readOnlyHint!==true||read.annotations?.destructiveHint!==false)return false;
    if(p.customHandler&&(read.custom!==true||read.handlerMethod!=='handleHostingWebsitesGetSettings'||read.method!==''||read.path!==''))return false;
    const expected=p.customHandler?p.params:{username:'string',software:'string',...p.params},schema=op.inputSchema;
    if(p.customHandler&&Object.keys(schema?.properties??{}).length!==Object.keys(expected).length)return false;
    return schema?.type==='object'&&Array.isArray(schema.required)&&JSON.stringify([...schema.required].sort())===JSON.stringify([...(p.required??Object.keys(expected))].sort())&&Object.entries(expected).every(([k,type])=>schema.properties?.[k]?.type===type);
  });
}
function exactPlan(plan){
  obj(plan,['schema','id','subject_sha256','site','action','input','target_sha256','before','after','created_at','expires_at']);
  need(plan.schema===1&&typeof plan.id==='string'&&UUID.test(plan.id)&&HASH.test(plan.subject_sha256??'')&&HASH.test(plan.target_sha256??'')&&Object.hasOwn(policies,plan.action)&&Number.isSafeInteger(plan.created_at)&&Number.isSafeInteger(plan.expires_at)&&plan.expires_at===plan.created_at+600,'INVALID_OFFICIAL_PLAN');
  domain(plan.site);
  const p=policies[plan.action];need(equal(p.input(plan.input),plan.input)&&object(plan.before)&&equal(p.after(plan.before,plan.input),plan.after),'INVALID_OFFICIAL_PLAN');
  need(Buffer.byteLength(canonical(plan))<=8192,'INVALID_OFFICIAL_PLAN');
  return plan;
}
function decode(s){
  need(typeof s==='string'&&s.length<=8192&&/^[A-Za-z0-9_-]+$/.test(s),'INVALID_OFFICIAL_APPROVAL');
  const data=Buffer.from(s,'base64url');need(data.toString('base64url')===s,'INVALID_OFFICIAL_APPROVAL');
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data))}catch{throw new GateError('INVALID_OFFICIAL_APPROVAL')}
}
function trustedUrl(value){
  let url;try{url=new URL(value)}catch{throw new GateError('INVALID_OFFICIAL_APPROVAL_CONFIG')}
  safeUrl(value,[url.hostname],false);need(url.href===value,'INVALID_OFFICIAL_APPROVAL_CONFIG');return value;
}
// A separate owner-approval key signs the exact plan digest. Durable
// consumption uses the plan ID, not a receipt ID, so issuing a second receipt
// cannot replay the same change. No approval is inferred from an MCP token.
export function createOfficialApprovalVerifier({issuer,audience,publicJwk,kid,consume,now=clock}){
  trustedUrl(issuer);trustedUrl(audience);
  need(publicJwk?.kty==='RSA'&&!Object.hasOwn(publicJwk,'d')&&typeof kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(kid)&&typeof consume==='function','INVALID_OFFICIAL_APPROVAL_CONFIG');
  let key;try{key=createPublicKey({key:publicJwk,format:'jwk'})}catch{throw new GateError('INVALID_OFFICIAL_APPROVAL_KEY')}
  need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048,'INVALID_OFFICIAL_APPROVAL_KEY');
  return async function authorize({receipt,plan,approval_sha256,actor}){
    const sub=owner(actor);exactPlan(plan);
    need(plan.subject_sha256===sha(Buffer.from(sub))&&approval_sha256===officialPlanDigest(plan),'OFFICIAL_PLAN_OWNER_OR_DIGEST_MISMATCH');
    need(typeof receipt==='string'&&receipt.length<=12288,'INVALID_OFFICIAL_APPROVAL');
    const parts=receipt.split('.');need(parts.length===3,'INVALID_OFFICIAL_APPROVAL');
    const [h,p,s]=parts,header=decode(h),claims=decode(p),sig=Buffer.from(s,'base64url');
    obj(header,['alg','typ','kid']);
    need(header.alg==='RS256'&&header.typ==='hmp-official-operation-approval+jwt'&&header.kid===kid&&sig.toString('base64url')===s&&verify('RSA-SHA256',Buffer.from(h+'.'+p),key,sig),'INVALID_OFFICIAL_APPROVAL_SIGNATURE');
    obj(claims,['iss','aud','sub','scope','site','action','plan_id','approval_sha256','iat','exp','jti']);
    const t=now();
    need(Number.isSafeInteger(t)&&claims.iss===issuer&&claims.aud===audience&&claims.sub===sub&&claims.scope==='hosting:official:approve'&&claims.site===plan.site&&claims.action===plan.action&&claims.plan_id===plan.id&&claims.approval_sha256===approval_sha256&&Number.isSafeInteger(claims.iat)&&Number.isSafeInteger(claims.exp)&&claims.iat>=t-120&&claims.iat<=t+5&&claims.exp>t&&claims.exp>claims.iat&&claims.exp<=claims.iat+120&&typeof claims.jti==='string'&&UUID.test(claims.jti)&&plan.expires_at>t,'OFFICIAL_APPROVAL_POLICY_REJECTED');
    need(await consume({id:plan.id,expiresAt:claims.exp,receiptSha256:sha(Buffer.from(receipt))})===true,'OFFICIAL_PLAN_REPLAY_OR_STORAGE_FAILURE');
    return true;
  };
}
export function createOfficialSiteChangeGate({operations,run,resolveSite,resolveInstallation,assertUnambiguousProviderDomain,authorizeApproval,authorizeSite,now=clock}){
  need([run,resolveSite,resolveInstallation,authorizeApproval,authorizeSite].every(fn=>typeof fn==='function'),'OFFICIAL_WRITES_NOT_CONFIGURED');
  const available=new Map(reviewedOfficialWrites(operations));
  async function resolve(site,p){
    const target=await resolveSite(site),installation=await resolveInstallation(target);
    need(target.site===site&&Number.isSafeInteger(target.order)&&target.order>0&&typeof target.username==='string'&&typeof installation.software==='string'&&installation.username===target.username,'OFFICIAL_WRITE_SCOPE_MISMATCH');
    if(p.customHandler){
      need(typeof assertUnambiguousProviderDomain==='function','OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
      await assertUnambiguousProviderDomain(target);
    }
    return {site,params:p.customHandler?{domain:site}:installation,digest:officialPlanDigest({site,order:target.order,username:target.username,software:installation.software,parent:target.parent??null,root:target.root??null})};
  }
  async function baseline(p,identity,input){return p.state(await run(p.read,identity.params),input,identity)}
  function policy(action){need(typeof action==='string'&&available.has(action),'OFFICIAL_WRITE_POLICY_NOT_AVAILABLE');return available.get(action)}
  async function load(args,actor,apply){
    obj(args,apply?['plan','approval_sha256','receipt']:['plan','approval_sha256']);
    const plan=exactPlan(args.plan),p=policy(plan.action),sub=owner(actor);
    need(plan.subject_sha256===sha(Buffer.from(sub))&&args.approval_sha256===officialPlanDigest(plan),'OFFICIAL_PLAN_OWNER_OR_DIGEST_MISMATCH');
    if(apply)need(now()>=plan.created_at-5&&now()<plan.expires_at,'OFFICIAL_PLAN_EXPIRED');
    need(await authorizeSite({site:plan.site,subject:sub})===true,'OFFICIAL_WRITE_SITE_NOT_AUTHORIZED');
    const identity=await resolve(plan.site,p);need(identity.digest===plan.target_sha256,'OFFICIAL_WRITE_TARGET_CHANGED');
    return {plan,p,identity,current:await baseline(p,identity,plan.input)};
  }
  return async function call(name,args,actor){
    const sub=owner(actor);
    if(name==='official_prepare_site_change'){
      obj(args,['site','action','input']);domain(args.site);const p=policy(args.action),input=p.input(args.input);
      need(await authorizeSite({site:args.site,subject:sub})===true,'OFFICIAL_WRITE_SITE_NOT_AUTHORIZED');
      const identity=await resolve(args.site,p),before=await baseline(p,identity,input),after=p.after(before,input);
      need(p.ackOnly||!equal(before,after),'OFFICIAL_CHANGE_NOOP');
      const t=now(),plan={schema:1,id:randomUUID(),subject_sha256:sha(Buffer.from(sub)),site:args.site,action:args.action,input,target_sha256:identity.digest,before,after,created_at:t,expires_at:t+600};
      exactPlan(plan);
      return {status:'OFFICIAL_PLAN_PREPARED_NO_WRITE',plan,approval_sha256:officialPlanDigest(plan),operation:p.write,asynchronous:p.async===true,rollback:p.ackOnly?'not_applicable':'new_approved_inverse_plan_required'};
    }
    need(['official_apply_site_change','official_inspect_site_change'].includes(name),'UNKNOWN_OFFICIAL_WRITE_TOOL');
    const apply=name==='official_apply_site_change';
    const {plan,p,identity,current}=await load(args,actor,apply);
    if(!apply)return {status:p.ackOnly?'CACHE_PURGE_NOT_INFERABLE_FROM_STATUS':equal(current,plan.after)?'EXPECTED_STATE_OBSERVED':equal(current,plan.before)?'BASELINE_STATE_OBSERVED':'DIFFERENT_STATE_OBSERVED',site:plan.site,plan_id:plan.id,current,execution_proven:false};
    need(equal(current,plan.before),'OFFICIAL_WRITE_BASELINE_CHANGED');
    need(await authorizeApproval({receipt:args.receipt,plan,approval_sha256:args.approval_sha256,actor})===true,'OFFICIAL_OWNER_APPROVAL_REQUIRED');
    // The plan is consumed before provider execution. An uncertain outcome is
    // never retried automatically, even when the official API is asynchronous.
    try{
      if(p.customHandler){
        // The upstream custom handler resolves a domain across the entire
        // provider account. Recheck exact uniqueness and baseline immediately
        // before invocation; never rely solely on approved-order inventory.
        const fresh=await resolve(plan.site,p);
        need(fresh.digest===plan.target_sha256&&equal(await baseline(p,fresh,plan.input),plan.before),'OFFICIAL_WRITE_BASELINE_CHANGED');
      }
      const response=await run(p.write,{...identity.params,...p.call(plan.input)});
      need(p.acknowledge?p.acknowledge(response,plan.input,identity):response===null||object(response)&&response.success!==false&&response.error===undefined,'OFFICIAL_WRITE_NOT_ACKNOWLEDGED');
      if(p.ackOnly)return {status:'PROVIDER_ACKNOWLEDGED_CACHE_PURGE_NOT_VERIFIED',site:plan.site,plan_id:plan.id,readback_verified:false};
      const afterIdentity=await resolve(plan.site,p);need(afterIdentity.digest===plan.target_sha256,'OFFICIAL_WRITE_TARGET_CHANGED');
      const observed=await baseline(p,afterIdentity,plan.input);
      if(equal(observed,plan.after))return {status:'OFFICIAL_EXPECTED_STATE_VERIFIED',site:plan.site,plan_id:plan.id,current:observed,readback_verified:true};
      if(p.async&&equal(observed,plan.before))return {status:'OFFICIAL_JOB_ACKNOWLEDGED_PENDING_READBACK',site:plan.site,plan_id:plan.id,current:observed,readback_verified:false};
      throw new GateError('OFFICIAL_WRITE_READBACK_MISMATCH');
    }catch{throw new GateError('OFFICIAL_CHANGE_UNCERTAIN_INSPECT_PLAN_DO_NOT_RETRY')}
  };
}
