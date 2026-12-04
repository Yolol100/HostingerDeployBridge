import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {createProductionApprovalVerifier,createProductionDispatcher,productionLeaseTargetDigest} from '../src/production-actions.mjs';
import {GateError} from '../src/security.mjs';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const publicJwk=publicKey.export({format:'jwk'});
const issuer='https://approvals.example.test/',audience='https://worker.example.test/production';
const now=100000,kid='fixture-key';
const actor={subject:'fixture-owner',scopes:new Set(['hosting:read','hosting:production'])};
const stagingActor={subject:actor.subject,scopes:new Set(['hosting:read','hosting:stage'])};
const plan={site:'fixture.example.test',path:'assets/style.css',plan_id:'9f9b9f90-1111-4111-8111-111111111111',approval_sha256:'a'.repeat(64)};
const action='production_apply_file_plan';
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
function token(overrides={},header={}){
 const h=Buffer.from(JSON.stringify({alg:'RS256',typ:'hmp-production-approval+jwt',kid,...header})).toString('base64url');
 const p=Buffer.from(JSON.stringify({iss:issuer,aud:audience,sub:actor.subject,scope:'hosting:production:approve',action,...plan,iat:now,exp:now+60,jti:randomUUID(),...overrides})).toString('base64url');
 return h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),privateKey).toString('base64url');
}
const fixtureLease=async target=>({target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>true,release:async()=>true});
function fixture(){
 const used=new Set(),calls=[];
 const authorizeApproval=createProductionApprovalVerifier({issuer,audience,publicJwk,kid,now:()=>now,consume:async v=>{if(used.has(v.id))return false;used.add(v.id);return true}});
 const storage={apply:async(...v)=>{calls.push(['apply',...v]);return {status:'fixture_applied'}},rollback:async(...v)=>{calls.push(['rollback',...v]);return {status:'fixture_rollback'}},prepareDelete:async(...v)=>{calls.push(['prepareDelete',...v]);return {status:'fixture_prepared'}},preflight:async(...v)=>{calls.push(['preflight',...v]);return {website_changed:false}}};
 const dispatch=createProductionDispatcher({storage,authorizeApproval,verifyRuntime:async()=>true,acquireExclusiveLease:fixtureLease});
 return {dispatch,authorizeApproval,calls,used,storage};
}
test('production service requires a separate production authorization and runtime verifier',async()=>{
 const f=fixture();
 await denied(f.dispatch(action,{...plan,receipt:token()},stagingActor),'PRODUCTION_AUTHORIZATION_REQUIRED');
 assert.equal(f.used.size,0);assert.equal(f.calls.length,0);
 const blocked=createProductionDispatcher({storage:f.storage,authorizeApproval:f.authorizeApproval,verifyRuntime:async()=>false,acquireExclusiveLease:fixtureLease});
 await denied(blocked(action,{...plan,receipt:token()},actor),'PRODUCTION_RUNTIME_NOT_VERIFIED');
 assert.equal(f.used.size,0);assert.equal(f.calls.length,0);
 assert.throws(()=>createProductionDispatcher({storage:f.storage,authorizeApproval:f.authorizeApproval}),GateError);
});
test('exact signed owner receipt is required and consumed before a mutation',async()=>{
 const f=fixture(),receipt=token();
 assert.deepEqual(await f.dispatch(action,{...plan,receipt},actor),{status:'fixture_applied'});
 assert.deepEqual(f.calls,[['apply',actor.subject,plan]]);
 await denied(f.dispatch(action,{...plan,receipt},actor),'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
 assert.equal(f.calls.length,1);assert.equal(f.used.size,1);
});
test('wrong audience, principal, action, expiry, signature and exact plan fail before storage',async()=>{
 const f=fixture();
 for(const [claims,code] of [
  [{aud:'https://other.example.test/production'},'PRODUCTION_APPROVAL_POLICY_REJECTED'],
  [{sub:'other-owner'},'PRODUCTION_APPROVAL_POLICY_REJECTED'],
  [{action:'production_rollback_file_plan'},'PRODUCTION_APPROVAL_POLICY_REJECTED'],
  [{exp:now},'PRODUCTION_APPROVAL_POLICY_REJECTED'],
  [{exp:now+121},'PRODUCTION_APPROVAL_POLICY_REJECTED'],
  [{path:'assets/other.css'},'PRODUCTION_APPROVAL_TARGET_MISMATCH'],
  [{approval_sha256:'b'.repeat(64)},'PRODUCTION_APPROVAL_TARGET_MISMATCH']
 ]){
  await denied(f.dispatch(action,{...plan,receipt:token(claims)},actor),code);
 }
 await denied(f.dispatch(action,{...plan,receipt:token({}, {alg:'none'})},actor),'INVALID_PRODUCTION_APPROVAL_SIGNATURE');
 await denied(f.dispatch(action,{...plan,receipt:token().replace(/\.[^.]+$/,'.AA')},actor),'INVALID_PRODUCTION_APPROVAL_SIGNATURE');
 assert.equal(f.calls.length,0);assert.equal(f.used.size,0);
});
test('move approvals bind both paths and rollback uses a distinct action',async()=>{
 const f=fixture(),moved={...plan,destination:'assets/new.css'};
 await denied(f.dispatch(action,{...moved,receipt:token()},actor),'PRODUCTION_APPROVAL_TARGET_MISMATCH');
 const approval=token({destination:moved.destination});
 await f.dispatch(action,{...moved,receipt:approval},actor);
 await denied(f.dispatch('production_rollback_file_plan',{...moved,receipt:approval},actor),'PRODUCTION_APPROVAL_POLICY_REJECTED');
 await f.dispatch('production_rollback_file_plan',{...moved,receipt:token({destination:moved.destination,action:'production_rollback_file_plan'})},actor);
 assert.equal(f.calls.length,2);assert.equal(f.calls[1][0],'rollback');
});
test('preflight and prepare are allowed only within the production boundary; arbitrary tools are refused',async()=>{
 const f=fixture();
 assert.deepEqual(await f.dispatch('production_preflight',{site:plan.site,path:plan.path},actor),{website_changed:false});
 await f.dispatch('production_prepare_delete',{site:plan.site,path:plan.path,expected_sha256:plan.approval_sha256},actor);
 assert.equal(f.calls.length,2);assert.equal(f.used.size,0);
 await denied(f.dispatch('execute',{operation:'hosting_websites_delete'},actor),'UNKNOWN_PRODUCTION_ACTION');
 await denied(f.dispatch('production_preflight',{site:plan.site,path:'../outside'},actor),'PROTECTED_OR_UNSAFE_PATH');
});
test('approval-store failure cannot execute a mutation',async()=>{
 const f=fixture();
 const approve=createProductionApprovalVerifier({issuer,audience,publicJwk,kid,now:()=>now,consume:async()=>false});
 const call=createProductionDispatcher({storage:f.storage,authorizeApproval:approve,verifyRuntime:async()=>true,acquireExclusiveLease:fixtureLease});
 await denied(call(action,{...plan,receipt:token()},actor),'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
 assert.equal(f.calls.length,0);
});

test('boolean or missing lease and wrong plan binding cannot consume approval or mutate',async()=>{
 const f=fixture(),base={storage:f.storage,authorizeApproval:f.authorizeApproval,verifyRuntime:async()=>true};
 await denied(createProductionDispatcher(base)(action,{...plan,receipt:token()},actor),'PRODUCTION_EXCLUSIVE_LEASE_REQUIRED');
 await denied(createProductionDispatcher({...base,acquireExclusiveLease:async()=>true})(action,{...plan,receipt:token()},actor),'PRODUCTION_EXCLUSIVE_LEASE_NOT_ACQUIRED');
 let released=0;
 const mismatch=createProductionDispatcher({...base,acquireExclusiveLease:async()=>({target_sha256:'0'.repeat(64),assertHeld:async()=>true,release:async()=>{released++;return true}})});
 await denied(mismatch(action,{...plan,receipt:token()},actor),'PRODUCTION_EXCLUSIVE_LEASE_TARGET_MISMATCH');
 assert.equal(released,1);assert.equal(f.used.size,0);assert.equal(f.calls.length,0);
});
test('lease remains held during runtime, approval and asynchronous storage; competing request cannot consume approval',async()=>{
 const f=fixture(),events=[];
 let active=false,entered,finish;
 const started=new Promise(resolve=>{entered=resolve}),pending=new Promise(resolve=>{finish=resolve});
 const acquireExclusiveLease=async target=>{
  assert.equal(target.site,plan.site);assert.equal(target.path,plan.path);assert.equal(target.plan_id,plan.plan_id);assert.equal(target.approval_sha256,plan.approval_sha256);assert.equal(Object.isFrozen(target),true);
  if(active)throw new GateError('FIXTURE_LEASE_BUSY');
  active=true;events.push('acquired');
  return {target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>active,release:async()=>{assert.equal(active,true);active=false;events.push('released');return true}};
 };
 const dispatch=createProductionDispatcher({storage:{apply:async()=>{assert.equal(active,true);events.push('storage-start');entered();await pending;assert.equal(active,true);events.push('storage-end');return {status:'fixture_applied'}}},verifyRuntime:async()=>{assert.equal(active,true);events.push('runtime');return true},authorizeApproval:async args=>{assert.equal(active,true);events.push('approval');return f.authorizeApproval(args)},acquireExclusiveLease});
 const first=dispatch(action,{...plan,receipt:token()},actor);
 await started;
 await denied(dispatch(action,{...plan,receipt:token()},actor),'FIXTURE_LEASE_BUSY');
 assert.equal(f.used.size,1);assert.equal(active,true);
 finish();assert.equal((await first).status,'fixture_applied');
 assert.deepEqual(events,['acquired','runtime','approval','storage-start','storage-end','released']);
 assert.equal(active,false);
});
test('lease loss before approval or storage fails closed; after storage requires plan reconciliation',async()=>{
 for(const lostAt of [1,2,3,4]){
  const f=fixture();let assertions=0,released=0;
  const acquireExclusiveLease=async target=>({target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>++assertions<lostAt,release:async()=>{released++;return true}});
  const dispatch=createProductionDispatcher({storage:f.storage,authorizeApproval:f.authorizeApproval,verifyRuntime:async()=>true,acquireExclusiveLease});
  await denied(dispatch(action,{...plan,receipt:token()},actor),lostAt===4?'PRODUCTION_LEASE_LOST_CHECK_PLAN_STATUS':'PRODUCTION_EXCLUSIVE_LEASE_NOT_HELD');
  assert.equal(released,1);assert.equal(f.calls.length,lostAt===4?1:0);assert.equal(f.used.size,lostAt>=3?1:0);
 }
});
test('release after rejected approval or storage exception; uncertain release cannot report success',async()=>{
 const f=fixture();let released=0;
 const acquireExclusiveLease=async target=>({target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>true,release:async()=>{released++;return true}});
 const base={storage:f.storage,authorizeApproval:f.authorizeApproval,verifyRuntime:async()=>true,acquireExclusiveLease};
 const dispatch=createProductionDispatcher(base);
 await denied(dispatch(action,{...plan,receipt:token({sub:'other-owner'})},actor),'PRODUCTION_APPROVAL_POLICY_REJECTED');
 assert.equal(released,1);
 const broken=createProductionDispatcher({...base,storage:{apply:async()=>{throw new GateError('FIXTURE_STORAGE_FAILED')}}});
 await denied(broken(action,{...plan,receipt:token()},actor),'FIXTURE_STORAGE_FAILED');
 assert.equal(released,2);
 const uncertain=createProductionDispatcher({...base,acquireExclusiveLease:async target=>({target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>true,release:async()=>false})});
 await denied(uncertain(action,{...plan,receipt:token()},actor),'PRODUCTION_LEASE_RELEASE_UNCERTAIN_CHECK_PLAN_STATUS');
 assert.equal(f.calls.length,1);
});
