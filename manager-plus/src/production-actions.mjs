import {createPublicKey,verify} from 'node:crypto';
import {GateError,need,obj,domain,relative,filePath,sha} from './security.mjs';

const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const SUBJECT=/^[A-Za-z0-9_.:@-]{1,128}$/;
const APPROVAL_SCOPE='hosting:production:approve';
const APPROVAL_TTL=120;
const READ_ACTIONS=Object.freeze({
  production_preflight:'preflight',
  production_read_exact_text:'readText',
  production_inspect_directory:'inspectDirectory',
  production_file_plan_status:'status',
  production_directory_plan_status:'directoryStatus'
});
const PREPARE_ACTIONS=Object.freeze({
  production_prepare_attachment:'prepareAttachment',
  production_prepare_text:'prepareText',
  production_prepare_delete:'prepareDelete',
  production_prepare_move:'prepareMove',
  production_prepare_directory:'prepareDirectory'
});
const MUTATION_ACTIONS=Object.freeze({
  production_apply_file_plan:'apply',
  production_rollback_file_plan:'rollback',
  production_apply_directory_plan:'applyDirectory',
  production_rollback_directory_plan:'rollbackDirectory'
});
const owner=actor=>{
  need(typeof actor?.subject==='string'&&SUBJECT.test(actor.subject)&&actor.scopes instanceof Set&&actor.scopes.has('hosting:read')&&actor.scopes.has('hosting:production'),'PRODUCTION_AUTHORIZATION_REQUIRED');
  return actor.subject;
};
const fixedHttps=value=>{
  let u;try{u=new URL(value)}catch{throw new GateError('INVALID_APPROVAL_ENDPOINT')}
  need(typeof value==='string'&&u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash&&(!u.port||u.port==='443')&&u.href===value,'INVALID_APPROVAL_ENDPOINT');
  return value;
};
function decode(part){
  need(typeof part==='string'&&part.length<=8192&&/^[A-Za-z0-9_-]+$/.test(part),'INVALID_PRODUCTION_APPROVAL');
  const raw=Buffer.from(part,'base64url');need(raw.toString('base64url')===part,'INVALID_PRODUCTION_APPROVAL');
  try{return JSON.parse(raw.toString('utf8'))}catch{throw new GateError('INVALID_PRODUCTION_APPROVAL')}
}
function exactPlan(args){
  obj(args,['site','path','plan_id','approval_sha256'],['destination']);
  domain(args.site);relative(args.path);
  if(Object.hasOwn(args,'destination')){filePath(args.path);filePath(args.destination);need(args.path!==args.destination,'INVALID_MOVE_PLAN');}
  need(typeof args.plan_id==='string'&&UUID.test(args.plan_id)&&typeof args.approval_sha256==='string'&&HASH.test(args.approval_sha256),'INVALID_PLAN_ID_OR_APPROVAL');
  return {site:args.site,path:args.path,plan_id:args.plan_id,approval_sha256:args.approval_sha256,...(Object.hasOwn(args,'destination')?{destination:args.destination}:{})};
}

// The independent owner-approval signer is not part of the MCP runtime.
// A valid plan digest by itself is never evidence of the owner's consent.
// consume must use an atomic durable store shared by every replica.
export function createProductionApprovalVerifier({issuer,audience,publicJwk,kid,consume,now=()=>Math.floor(Date.now()/1000)}){
  fixedHttps(issuer);fixedHttps(audience);
  need(typeof kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(kid)&&publicJwk?.kty==='RSA'&&!Object.hasOwn(publicJwk,'d')&&typeof consume==='function','INVALID_PRODUCTION_APPROVAL_CONFIG');
  let key;try{key=createPublicKey({key:publicJwk,format:'jwk'})}catch{throw new GateError('INVALID_PRODUCTION_APPROVAL_KEY')}
  need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048,'INVALID_PRODUCTION_APPROVAL_KEY');
  return async function authorize({receipt,actor,action,plan}){
    const sub=owner(actor);const target=exactPlan(plan);
    need(Object.hasOwn(MUTATION_ACTIONS,action),'UNKNOWN_PRODUCTION_ACTION');
    need(typeof receipt==='string'&&receipt.length<=12288,'INVALID_PRODUCTION_APPROVAL');
    const parts=receipt.split('.');need(parts.length===3,'INVALID_PRODUCTION_APPROVAL');
    const [h,p,s]=parts;const header=decode(h),claims=decode(p);
    obj(header,['alg','typ','kid']);
    const sig=Buffer.from(s,'base64url');
    need(header.alg==='RS256'&&header.typ==='hmp-production-approval+jwt'&&header.kid===kid&&sig.toString('base64url')===s&&verify('RSA-SHA256',Buffer.from(h+'.'+p),key,sig),'INVALID_PRODUCTION_APPROVAL_SIGNATURE');
    obj(claims,['iss','aud','sub','scope','action','site','path','plan_id','approval_sha256','iat','exp','jti'],['destination']);
    const t=now();need(Number.isSafeInteger(t)&&claims.iss===issuer&&claims.aud===audience&&claims.sub===sub&&claims.scope===APPROVAL_SCOPE&&claims.action===action&&Number.isSafeInteger(claims.iat)&&Number.isSafeInteger(claims.exp)&&claims.iat<=t+5&&claims.iat>=t-APPROVAL_TTL&&claims.exp>t&&claims.exp>claims.iat&&claims.exp<=claims.iat+APPROVAL_TTL&&typeof claims.jti==='string'&&UUID.test(claims.jti),'PRODUCTION_APPROVAL_POLICY_REJECTED');
    const claimPlan=exactPlan({site:claims.site,path:claims.path,plan_id:claims.plan_id,approval_sha256:claims.approval_sha256,...(Object.hasOwn(claims,'destination')?{destination:claims.destination}:{})});
    need(JSON.stringify(claimPlan)===JSON.stringify(target),'PRODUCTION_APPROVAL_TARGET_MISMATCH');
    // Never call storage on an uncertain or already consumed approval.
    need(await consume({id:claims.jti,expiresAt:claims.exp,receiptSha256:sha(Buffer.from(receipt))})===true,'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
    return true;
  };
}

// The trusted deployment adapter must continuously exclude competing writers;
// an environment flag or a sampled lock state is not live lease evidence.
export function productionLeaseTargetDigest(target){
  return sha(Buffer.from(JSON.stringify(target)));
}
async function withProductionLease(acquireExclusiveLease,target,work){
  need(typeof acquireExclusiveLease==='function','PRODUCTION_EXCLUSIVE_LEASE_REQUIRED');
  const lease=await acquireExclusiveLease(target);
  need(lease&&typeof lease==='object'&&typeof lease.release==='function','PRODUCTION_EXCLUSIVE_LEASE_NOT_ACQUIRED');
  let mutationStarted=false;
  async function held(){
    const code=mutationStarted?'PRODUCTION_LEASE_LOST_CHECK_PLAN_STATUS':'PRODUCTION_EXCLUSIVE_LEASE_NOT_HELD';
    try{need(await lease.assertHeld()===true,code)}catch{throw new GateError(code)}
  }
  try{
    need(lease.target_sha256===productionLeaseTargetDigest(target)&&typeof lease.assertHeld==='function','PRODUCTION_EXCLUSIVE_LEASE_TARGET_MISMATCH');
    await held();
    const result=await work(held,()=>{mutationStarted=true});
    await held();
    return result;
  }finally{
    try{need(await lease.release()===true,'PRODUCTION_LEASE_RELEASE_UNCERTAIN_CHECK_PLAN_STATUS')}
    catch{throw new GateError('PRODUCTION_LEASE_RELEASE_UNCERTAIN_CHECK_PLAN_STATUS')}
  }
}
// Runtime identity is checked again inside the held lease before approval.
export function createProductionDispatcher({storage,authorizeApproval,verifyRuntime,acquireExclusiveLease,stateProbe}){
  need(storage&&typeof storage==='object'&&typeof authorizeApproval==='function'&&typeof verifyRuntime==='function','PRODUCTION_SERVICE_NOT_CONFIGURED');
  return async function dispatch(action,args,actor){
    const subject=owner(actor);
    if(action==='production_state_probe_begin'||action==='production_state_probe_verify'){
      need(typeof stateProbe==='function','PRIVATE_STATE_PROBE_NOT_CONFIGURED');
      obj(args,action==='production_state_probe_begin'?['site','path']:['site','path','probe_id','probe_sha256']);
      domain(args.site);filePath(args.path);
      need(await verifyRuntime(Object.freeze({subject,action,site:args.site,path:args.path}))===true,'PRODUCTION_RUNTIME_NOT_VERIFIED');
      return stateProbe(action,args,subject);
    }
    need(typeof action==='string'&&(Object.hasOwn(READ_ACTIONS,action)||Object.hasOwn(PREPARE_ACTIONS,action)||Object.hasOwn(MUTATION_ACTIONS,action)),'UNKNOWN_PRODUCTION_ACTION');
    const isMutation=Object.hasOwn(MUTATION_ACTIONS,action),isPrepare=Object.hasOwn(PREPARE_ACTIONS,action);
    let payload=args,receipt;
    if(isMutation){
      obj(args,['site','path','plan_id','approval_sha256','receipt'],['destination']);
      ({receipt,...payload}=args);payload=exactPlan(payload);
    }else if(action==='production_file_plan_status'||action==='production_directory_plan_status')payload=exactPlan(args);
    else if(!isPrepare)obj(args,['site','path']);
    else{
      const required={
        production_prepare_attachment:['site','path','operation','file'],
        production_prepare_text:['site','path','expected_sha256','text'],
        production_prepare_delete:['site','path','expected_sha256'],
        production_prepare_move:['site','path','destination','expected_sha256'],
        production_prepare_directory:['site','path','operation','expected_sha256']
      }[action];
      obj(args,required);
    }
    domain(payload.site);relative(payload.path);
    if(Object.hasOwn(payload,'destination'))relative(payload.destination);
    const target=Object.freeze({subject,action,site:payload.site,path:payload.path,...(Object.hasOwn(payload,'destination')?{destination:payload.destination}:{}),...(isMutation?{plan_id:payload.plan_id,approval_sha256:payload.approval_sha256}:{})});
    if(isMutation){
      return withProductionLease(acquireExclusiveLease,target,async(held,markStarted)=>{
        need(await verifyRuntime(target)===true,'PRODUCTION_RUNTIME_NOT_VERIFIED');
        await held();
        // Receipts are consumed only after acquiring the exact held lease.
        need(await authorizeApproval({receipt,actor,action,plan:payload})===true,'PRODUCTION_OWNER_APPROVAL_REQUIRED');
        await held();
        markStarted();
        // Await storage, including recovery/journal handling, before release.
        if(action==='production_apply_file_plan'&&typeof storage.applyApprovedFilePlan==='function')return await storage.applyApprovedFilePlan(subject,payload,held);
        return await storage[MUTATION_ACTIONS[action]](subject,payload);
      });
    }
    need(await verifyRuntime(target)===true,'PRODUCTION_RUNTIME_NOT_VERIFIED');
    if(isPrepare)return storage[PREPARE_ACTIONS[action]](subject,payload);
    if(action==='production_file_plan_status'||action==='production_directory_plan_status')return storage[READ_ACTIONS[action]](subject,payload);
    return storage[READ_ACTIONS[action]](payload.site,payload.path);
  };
}
