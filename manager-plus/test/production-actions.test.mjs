import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {createProductionApprovalVerifier,createProductionDispatcher} from '../src/production-actions.mjs';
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
function fixture(){
 const used=new Set(),calls=[];
 const authorizeApproval=createProductionApprovalVerifier({issuer,audience,publicJwk,kid,now:()=>now,consume:async v=>{if(used.has(v.id))return false;used.add(v.id);return true}});
 const storage={apply:async(...v)=>{calls.push(['apply',...v]);return {status:'fixture_applied'}},rollback:async(...v)=>{calls.push(['rollback',...v]);return {status:'fixture_rollback'}},prepareDelete:async(...v)=>{calls.push(['prepareDelete',...v]);return {status:'fixture_prepared'}},preflight:async(...v)=>{calls.push(['preflight',...v]);return {website_changed:false}}};
 const dispatch=createProductionDispatcher({storage,authorizeApproval,verifyRuntime:async()=>true});
 return {dispatch,authorizeApproval,calls,used,storage};
}
test('production service requires a separate production authorization and runtime verifier',async()=>{
 const f=fixture();
 await denied(f.dispatch(action,{...plan,receipt:token()},stagingActor),'PRODUCTION_AUTHORIZATION_REQUIRED');
 assert.equal(f.used.size,0);assert.equal(f.calls.length,0);
 const blocked=createProductionDispatcher({storage:f.storage,authorizeApproval:f.authorizeApproval,verifyRuntime:async()=>false});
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
 const call=createProductionDispatcher({storage:f.storage,authorizeApproval:approve,verifyRuntime:async()=>true});
 await denied(call(action,{...plan,receipt:token()},actor),'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
 assert.equal(f.calls.length,0);
});
