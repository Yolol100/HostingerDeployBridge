import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {createServer,request as httpRequest} from 'node:http';
import {once} from 'node:events';
import {sha,GateError} from '../src/security.mjs';
import {ProductionStorage,productionPolicies} from '../src/production-storage.mjs';
import {createProductionApprovalVerifier,createProductionDispatcher,productionLeaseTargetDigest} from '../src/production-actions.mjs';
import {createDurableApprovalLedger} from '../src/production-approval-ledger.mjs';
import {createProductionTransport,createProductionWorkerVerifier,createProductionWorkerHandler} from '../src/production-transport.mjs';

const SITE='production.example.test',OTHER='other.example.test',REL='assets/canary.txt',SUB='fixture-owner';
const ISSUER='https://manager.example.test/',APPROVER='https://approvals.example.test/',AUD='https://worker.example.test/v1/production';
const initial=Buffer.from('fixture baseline\r\n');
const now=100000;
const signing=generateKeyPairSync('rsa',{modulusLength:2048}),approvalSigning=generateKeyPairSync('rsa',{modulusLength:2048});
const privateJwk=signing.privateKey.export({format:'jwk'}),publicJwk=signing.publicKey.export({format:'jwk'});
const actor={subject:SUB,scopes:new Set(['hosting:read','hosting:production'])};
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
const planArgs=p=>({site:p.site,path:p.path,plan_id:p.plan_id,approval_sha256:p.approval_sha256,...(p.destination?{destination:p.destination}:{})});
function approve(action,plan){
 const h=Buffer.from(JSON.stringify({alg:'RS256',typ:'hmp-production-approval+jwt',kid:'approval'})).toString('base64url');
 const p=Buffer.from(JSON.stringify({iss:APPROVER,aud:AUD,sub:SUB,scope:'hosting:production:approve',action,...plan,iat:now,exp:now+60,jti:randomUUID()})).toString('base64url');
 return h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),approvalSigning.privateKey).toString('base64url');
}
async function fixture(t,{native=false,durability=true,wrongOffset=false,wrongMode=false,loseAtPatch=false}={}){
 const temp=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-worker-fixture-'));t.after(()=>fs.rm(temp,{recursive:true,force:true}));
 const root=path.join(temp,'public_html'),stateDir=path.join(temp,'private-state');
 await fs.mkdir(path.join(root,'assets'),{recursive:true,mode:0o755});await fs.mkdir(stateDir,{mode:0o700});
 const file=path.join(root,REL);await fs.writeFile(file,initial,{mode:0o640});
 const record={domain:SITE,parent:SITE,root,parentRoot:root,relativeRoot:'',type:'wordpress',account:'fixture',order:1,excludedRoots:[]};
 const nativeCalls=[];let fixtureLeaseHeld=false;
 const nativeUpload=native?{token:'synthetic-provider-token',allowedHosts:['uploads.example.test'],verifyDurableState:async(claim,digest)=>{
   assert.equal(fixtureLeaseHeld,true);assert.equal(claim.site,SITE);
   return durability?{claim_sha256:digest,plan_persistence_verified:true,replay_storage_verified:true,backup_sha256:claim.backup_sha256,backup_persistence_verified:true}:false;
 },requestCredentials:async(_url,opts)=>{assert.equal(fixtureLeaseHeld,true);nativeCalls.push('credentials');assert.deepEqual(JSON.parse(opts.body),{username:'fixture',domain:SITE});return {url:'https://uploads.example.test/upload',auth_key:'test-auth',rest_auth_key:'test-rest'}},request:async(url,opts)=>{
   assert.equal(fixtureLeaseHeld,true);assert.equal(url,'https://uploads.example.test/upload/'+REL+'?override=true');nativeCalls.push(opts.method);
   if(opts.method==='PATCH'){
     await fs.writeFile(file,opts.body,{mode:0o644});if(wrongMode)await fs.chmod(file,0o666);if(loseAtPatch)fixtureLeaseHeld=false;
     return {body:Buffer.alloc(0),uploadOffset:wrongOffset?'0':String(opts.body.length)};
   }
   return Buffer.alloc(0);
 }}:undefined;
 const storage=new ProductionStorage({provider:{resolve:async()=>record},policies:productionPolicies([{site:SITE,parent:SITE,root,parentRoot:root,account:'fixture',order:1,prefixes:['assets'],allowCreate:true,allowDelete:true,allowMove:true,allowDirectories:true,exclusiveFilesystemLease:true}]),stateDir,enabled:true,liveEnabled:true,nativeUpload});
 const useApproval=createDurableApprovalLedger({storage,now:()=>now});
 const useTransport=createDurableApprovalLedger({storage,namespace:'transport',now:()=>now});
 const auth=createProductionWorkerVerifier({issuer:ISSUER,audience:AUD,publicJwk,kid:'transport',allowedSites:[{site:SITE,subjects:[SUB]}],consume:useTransport,now:()=>now});
 const approval=createProductionApprovalVerifier({issuer:APPROVER,audience:AUD,publicJwk:approvalSigning.publicKey.export({format:'jwk'}),kid:'approval',consume:useApproval,now:()=>now});
 const dispatch=createProductionDispatcher({storage,authorizeApproval:approval,acquireExclusiveLease:async target=>{
   // Only the disposable isolated fixture is controlled by this lease.
   assert.equal(fixtureLeaseHeld,false);
   fixtureLeaseHeld=true;
   return {target_sha256:productionLeaseTargetDigest(target),assertHeld:async()=>fixtureLeaseHeld,release:async()=>{fixtureLeaseHeld=false;return true}};
 },verifyRuntime:async v=>{
   // A synthetic exclusive test root, not a production lease.
   await storage.scope(v.site,v.path);await storage.privateState();return true;
 }});
 const server=createServer(createProductionWorkerHandler({audience:AUD,authenticate:auth,dispatch}));
 server.requestTimeout=10000;server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 const calls=[];
 async function send(url,opts){
  assert.equal(url,AUD);assert.deepEqual(opts.hosts,['worker.example.test']);assert.deepEqual(opts.statuses,[200]);assert.equal(opts.method,'POST');
  calls.push({url,opts});
  return new Promise((resolve,reject)=>{
   const req=httpRequest({hostname:'127.0.0.1',port:server.address().port,path:'/v1/production',method:'POST',headers:{...opts.headers,Host:'worker.example.test'}},res=>{
    const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>res.statusCode===200?resolve(Buffer.concat(chunks)):reject(new GateError('UPSTREAM_HTTP_'+res.statusCode)));
   });
   req.on('error',reject);req.end(opts.body);
  });
 }
 const config={issuer:ISSUER,privateJwk,kid:'transport',routes:[{site:SITE,endpoint:AUD,subjects:[SUB]}],now:()=>now};
 const client=createProductionTransport({...config,request:send});
 return {client,calls,auth,approval,send,file,storage,config,stateDir,nativeCalls};
}
test('real worker HTTP boundary runs signed preflight, deletion, readback and rollback with separate approval and transport ledgers',async t=>{
 const f=await fixture(t);
 const pre=await f.client('production_preflight',{site:SITE,path:REL},actor);
 assert.equal(pre.baseline_sha256,sha(initial));assert.equal(pre.write_access_verified,false);
 const p=await f.client('production_prepare_delete',{site:SITE,path:REL,expected_sha256:sha(initial)},actor);
 assert.deepEqual(await fs.readFile(f.file),initial);
 const args=planArgs(p),apply='production_apply_file_plan',rollback='production_rollback_file_plan';
 const receipt=approve(apply,args);
 assert.equal((await f.client(apply,{...args,receipt},actor)).status,'REMOVED_ABSENCE_VERIFIED');
 await assert.rejects(fs.stat(f.file),{code:'ENOENT'});
 assert.equal((await f.client('production_file_plan_status',args,actor)).status,'applied');
 await denied(f.client(apply,{...args,receipt},actor),'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
 assert.equal((await f.client(rollback,{...args,receipt:approve(rollback,args)},actor)).status,'ROLLED_BACK_VERIFIED');
 assert.deepEqual(await fs.readFile(f.file),initial);assert.equal((await fs.stat(f.file)).mode&0o777,0o640);
 assert.equal((await fs.readdir(path.join(f.stateDir,'production-approvals'))).length,2);
 assert.equal((await fs.readdir(path.join(f.stateDir,'production-transport-receipts'))).length,6);
});
test('worker verifies body, audience, exact site, scope, and replay before dispatch',async t=>{
 const f=await fixture(t);
 await f.client('production_preflight',{site:SITE,path:REL},actor);
 const {opts}=f.calls[0];
 await denied(f.auth(opts.headers.Authorization,opts.body),'WORKER_REQUEST_REPLAY_OR_STORAGE_FAILURE');
 const tampered=Buffer.from(JSON.stringify({...JSON.parse(opts.body),args:{site:SITE,path:'assets/other.txt'}}));
 await denied(f.auth(opts.headers.Authorization,tampered),'WORKER_ASSERTION_POLICY_REJECTED');
 await denied(f.client('production_preflight',{site:OTHER,path:REL},actor),'WORKER_SITE_NOT_AUTHORIZED');
 await denied(f.client('production_preflight',{site:SITE,path:REL},{...actor,scopes:new Set(['hosting:read','hosting:stage'])}),'PRODUCTION_AUTHORIZATION_REQUIRED');
 await denied(f.client('execute',{site:SITE,path:REL},actor),'UNKNOWN_PRODUCTION_ACTION');
 assert.equal(f.calls.length,1);
});
test('transport cannot be redirected via caller input and uncertain mutation response is not retried',async t=>{
 const f=await fixture(t);
 assert.throws(()=>createProductionTransport({...f.config,routes:[{site:SITE,endpoint:'http://worker.example.test/v1/production',subjects:[SUB]}]}),GateError);
 assert.throws(()=>createProductionTransport({...f.config,routes:[{site:SITE,endpoint:'https://worker.example.test/v1/production?redirect=1',subjects:[SUB]}]}),GateError);
 let n=0;
 const client=createProductionTransport({...f.config,request:async(url,opts)=>{n++;assert.equal(url,AUD);assert.equal(opts.method,'POST');throw Error('lost response')}});
 await denied(client('production_apply_file_plan',{site:SITE,path:REL,plan_id:randomUUID(),approval_sha256:'a'.repeat(64),receipt:'fixture'},actor),'PRODUCTION_TRANSPORT_UNCERTAIN_CHECK_PLAN_STATUS');
 assert.equal(n,1);assert.deepEqual(await fs.readFile(f.file),initial);
});
test('transport receipt is not accepted as independent owner approval',async t=>{
 const f=await fixture(t);
 const p=await f.client('production_prepare_delete',{site:SITE,path:REL,expected_sha256:sha(initial)},actor);
 const transportReceipt=f.calls[0].opts.headers.Authorization.slice(7);
 await assert.rejects(f.client('production_apply_file_plan',{...planArgs(p),receipt:transportReceipt},actor),GateError);
 assert.deepEqual(await fs.readFile(f.file),initial);
});

test('signed approved native upload plan uses durable backup and held lease; separate rollback restores original bytes and mode',async t=>{
 const f=await fixture(t,{native:true});
 const replacement='new exact content',p=await f.client('production_prepare_text',{site:SITE,path:REL,expected_sha256:sha(initial),text:replacement},actor);
 assert.equal(p.transport,'hostinger_tus_https');assert.deepEqual(await fs.readFile(f.file),initial);
 assert.deepEqual(await fs.readFile(path.join(f.stateDir,p.plan_id,'old.bin')),initial);
 const args=planArgs(p),apply='production_apply_file_plan',rollback='production_rollback_file_plan';
 const originalPlan=JSON.parse(await fs.readFile(path.join(f.stateDir,p.plan_id,'plan.json'),'utf8'));
 assert.equal(originalPlan.transport,'hostinger_tus_https');
 await denied(f.storage.apply(SUB,args),'NATIVE_UPLOAD_APPROVAL_CONTEXT_REQUIRED');
 await assert.rejects(f.client(apply,{...args,receipt:'not-a-signed-approval'},actor),GateError);
 assert.deepEqual(f.nativeCalls,[]);
 const receipt=approve(apply,args),done=await f.client(apply,{...args,receipt},actor);
 assert.equal(done.status,'APPLIED_BYTES_AND_MODE_VERIFIED');assert.equal(done.transport,'hostinger_tus_https');
 assert.deepEqual(f.nativeCalls,['credentials','POST','PATCH']);assert.equal(await fs.readFile(f.file,'utf8'),replacement);
 await denied(f.client(apply,{...args,receipt},actor),'PRODUCTION_APPROVAL_REPLAY_OR_STORAGE_FAILURE');
 assert.equal((await f.client(rollback,{...args,receipt:approve(rollback,args)},actor)).status,'ROLLED_BACK_VERIFIED');
 assert.deepEqual(await fs.readFile(f.file),initial);assert.equal((await fs.stat(f.file)).mode&0o777,0o640);
 assert.equal((await f.client('production_file_plan_status',args,actor)).status,'rolled_back');
});
test('native plans cannot silently downgrade to local apply; missing durability leaves plan prepared',async t=>{
 const f=await fixture(t,{native:true,durability:false});
 const p=await f.client('production_prepare_text',{site:SITE,path:REL,expected_sha256:sha(initial),text:'replacement'},actor),args=planArgs(p),action='production_apply_file_plan';
 await denied(f.client(action,{...args,receipt:approve(action,args)},actor),'NATIVE_UPLOAD_DURABILITY_NOT_VERIFIED');
 assert.equal((await f.client('production_file_plan_status',args,actor)).status,'prepared');assert.deepEqual(f.nativeCalls,[]);
 f.storage.nativeUpload=undefined;
 await denied(f.client(action,{...args,receipt:approve(action,args)},actor),'NATIVE_UPLOAD_NOT_CONFIGURED');
 assert.deepEqual(await fs.readFile(f.file),initial);assert.deepEqual(f.nativeCalls,[]);
});
test('native offset or mode mismatch retains recovery journal and refuses replay or fallback',async t=>{
 for(const options of [{wrongOffset:true},{wrongMode:true}]){
  const f=await fixture(t,{native:true,...options});
  const p=await f.client('production_prepare_text',{site:SITE,path:REL,expected_sha256:sha(initial),text:'new bytes'},actor),args=planArgs(p),action='production_apply_file_plan';
  await denied(f.client(action,{...args,receipt:approve(action,args)},actor),'RECOVERY_REQUIRED_DO_NOT_RETRY');
  assert.deepEqual(f.nativeCalls,['credentials','POST','PATCH']);
  assert.equal((await f.client('production_file_plan_status',args,actor)).status,'recovery_required');
  await denied(f.client(action,{...args,receipt:approve(action,args)},actor),'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR');
  assert.deepEqual(f.nativeCalls,['credentials','POST','PATCH']);
  assert.deepEqual(await fs.readFile(path.join(f.stateDir,p.plan_id,'old.bin')),initial);
 }
});
test('native mode still routes delete and move through existing local plans and never calls upload credentials',async t=>{
 const f=await fixture(t,{native:true});
 const p=await f.client('production_prepare_delete',{site:SITE,path:REL,expected_sha256:sha(initial)},actor);
 assert.equal(p.transport,'local_atomic');
 const args=planArgs(p),action='production_apply_file_plan',rollback='production_rollback_file_plan';
 assert.equal((await f.client(action,{...args,receipt:approve(action,args)},actor)).status,'REMOVED_ABSENCE_VERIFIED');
 assert.equal((await f.client(rollback,{...args,receipt:approve(rollback,args)},actor)).status,'ROLLED_BACK_VERIFIED');
 assert.deepEqual(f.nativeCalls,[]);assert.deepEqual(await fs.readFile(f.file),initial);
});
