import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {once} from 'node:events';
import {generateKeyPairSync} from 'node:crypto';
import {ProductionInventoryProvider} from '../src/production-provider.mjs';
import {productionPolicies} from '../src/production-storage.mjs';
import {configureProductionWorker,productionWorkerStartup} from '../src/production-worker.mjs';
import {createProductionStateProbe} from '../src/production-state-probe.mjs';
import {createProductionTransport} from '../src/production-transport.mjs';
import {sha,GateError} from '../src/security.mjs';
const SITE='fixture.example.test',PARENT='example.test',ACCOUNT='fixture',ORDER=17,SUB='123456';
const manager='https://manager.example.test',worker='https://worker.example.test',endpoint=worker+'/v1/production';
const key=generateKeyPairSync('rsa',{modulusLength:2048});
const privateJwk=key.privateKey.export({format:'jwk'}),publicJwk=key.publicKey.export({format:'jwk'});
const now=100000,actor={subject:SUB,scopes:new Set(['hosting:read','hosting:production'])};
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
const row=(domain,root,parent_domain=null,is_enabled=true,website_type='wordpress',username=ACCOUNT)=>({domain,root_directory:root,parent_domain,is_enabled,website_type,username,order_id:ORDER});
const policy=(root,parentRoot=root,parent=SITE)=>({site:SITE,parent,root,parentRoot,account:ACCOUNT,order:ORDER,prefixes:['assets'],allowCreate:true,allowDelete:true,allowMove:true,allowDirectories:true,exclusiveFilesystemLease:true});
test('worker resolves exact subdomain from the full approved order and protects inactive nested sites',async()=>{
 const parentRoot='/home/fixture/domains/example.test/public_html',root=parentRoot+'/fixture';
 let rows=[row(PARENT,parentRoot),row(SITE,root,PARENT),row('nested.fixture.example.test',root+'/nested',SITE,false),row('builder.example.test',null,null,true,'horizons',null)];
 // Actual subdomain naming must be consistent with provider parent mapping.
 const target={...policy(root,parentRoot,PARENT)};
 const p=new ProductionInventoryProvider({provider:{call:async(route,query)=>{assert.equal(route,'/websites');assert.equal(query.order_id,ORDER);return {data:rows,meta:{current_page:query.page,total:rows.length}}}},policies:productionPolicies([target])});
 const result=await p.resolve(SITE);assert.equal(result.parent,PARENT);assert.equal(result.relativeRoot,'fixture');assert.deepEqual(result.excludedRoots,['nested']);
 rows=[...rows,row('alias.example.test',root)];
 await denied(p.resolve(SITE),'AMBIGUOUS_WORKER_ROOT');
});
test('worker rejects incomplete inventory and unverified mappings before filesystem access',async()=>{
 const root='/home/fixture/domains/fixture.example.test/public_html',policies=productionPolicies([policy(root)]);
 let data=[row(SITE,root)];
 const provider=new ProductionInventoryProvider({provider:{call:async(route,query)=>({data,meta:{current_page:query.page,total:data.length}})},policies});
 data=[row(SITE,root,null,false)];await denied(provider.resolve(SITE),'PRODUCTION_TARGET_MAPPING_MISMATCH');
 data=[row(SITE,root),row('unknown.example.test',null,null,true,'other',null)];await denied(provider.resolve(SITE),'INCOMPLETE_WORKER_ROOT_MAPPING');
});
test('configured preflight worker uses real signed HTTP boundary and refuses all preparation and write requests',async t=>{
 const temp=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-configured-worker-'));t.after(()=>fs.rm(temp,{recursive:true,force:true}));
 const root=path.join(temp,'public_html'),stateDir=path.join(temp,'private-state'),file=path.join(root,'assets/canary.txt');
 await fs.mkdir(path.dirname(file),{recursive:true,mode:0o755});await fs.mkdir(stateDir,{mode:0o700});await fs.writeFile(file,'fixture baseline',{mode:0o640});
 const env={HMP_WORKER_MODE:'preflight',HMP_WORKER_DURABLE_STATE_CONFIRMED:'true',HMP_WORKER_PUBLIC_URL:worker,HMP_WORKER_MANAGER_ORIGIN:manager,HMP_WORKER_PRODUCTION_POLICIES:JSON.stringify([policy(root)]),HMP_WORKER_ALLOWED_SITES:JSON.stringify([{site:SITE,subjects:[SUB]}]),HMP_WORKER_HOSTINGER_API_TOKEN:'synthetic-worker-provider-token',HMP_WORKER_PRIVATE_STATE_DIR:stateDir,HMP_WORKER_MANAGER_PUBLIC_JWK:JSON.stringify(publicJwk),HMP_WORKER_MANAGER_KEY_ID:'fixture'};
 const providerRequest=async(raw,options)=>{
  const u=new URL(raw);assert.equal(u.hostname,'developers.hostinger.com');assert.equal(u.pathname,'/api/hosting/v1/websites');assert.equal(u.searchParams.get('order_id'),String(ORDER));assert.equal(options.method,'GET');
  return {data:[row(SITE,root)],meta:{current_page:1,total:1}};
 };
 let configured=configureProductionWorker({env,providerRequest,now:()=>now});
 let s=configured.server;s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>new Promise(resolve=>s.close(resolve)));
 const request=async(url,opts)=>new Promise((resolve,reject)=>{
   assert.equal(url,endpoint);
   const r=http.request({hostname:'127.0.0.1',port:s.address().port,path:'/v1/production',method:'POST',headers:{...opts.headers,Host:'worker.example.test'}},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>res.statusCode===200?resolve(Buffer.concat(chunks)):reject(new GateError('UPSTREAM_HTTP_'+res.statusCode)));});r.on('error',reject);r.end(opts.body);
 });
 const client=createProductionTransport({issuer:manager+'/',privateJwk,kid:'fixture',routes:[{site:SITE,endpoint,subjects:[SUB]}],request,now:()=>now});
 const rel='assets/canary.txt',r=await client('production_preflight',{site:SITE,path:rel},actor);
 assert.equal(r.baseline_sha256,sha(Buffer.from('fixture baseline')));assert.equal(r.write_access_verified,false);
 assert.equal((await client('production_read_exact_text',{site:SITE,path:rel},actor)).content,'fixture baseline');
 const marker=await client('production_state_probe_begin',{site:SITE,path:rel},actor);
 assert.equal(marker.status,'PRIVATE_STATE_MARKER_CREATED');assert.equal(marker.persistence_observed,false);
 const probeArgs={site:SITE,path:rel,probe_id:marker.probe_id,probe_sha256:marker.probe_sha256};
 assert.equal((await client('production_state_probe_verify',probeArgs,actor)).persistence_observed,false);
 await denied(client('production_state_probe_verify',{...probeArgs,probe_sha256:'a'.repeat(64)},actor),'PRIVATE_STATE_PROBE_DIGEST_MISMATCH');
 await denied(client('production_state_probe_verify',{...probeArgs,path:'assets/other.txt'},actor),'PRIVATE_STATE_PROBE_TARGET_MISMATCH');
 await new Promise(resolve=>s.close(resolve));
 configured=configureProductionWorker({env,providerRequest,now:()=>now});
 s=configured.server;s.listen(0,'127.0.0.1');await once(s,'listening');
 const observed=await client('production_state_probe_verify',probeArgs,actor);
 assert.equal(observed.different_worker_instance,true);assert.equal(observed.persistence_observed,true);
 assert.equal(observed.replica_sharing_verified,false);assert.equal(observed.write_access_verified,false);assert.equal(observed.website_changed,false);
 assert.equal(await fs.readFile(file,'utf8'),'fixture baseline');
 const recordPath=path.join(stateDir,'worker-state-probes','slot-'+marker.probe_id.slice(0,2));
 assert.equal((await fs.stat(recordPath)).mode&0o777,0o600);
 await fs.chmod(recordPath,0o644);
 await denied(client('production_state_probe_verify',probeArgs,actor),'UNSAFE_PRIVATE_STATE_PROBE_RECORD');
 await fs.chmod(recordPath,0o600);
 await denied(client('production_prepare_delete',{site:SITE,path:rel,expected_sha256:r.baseline_sha256},actor),'WORKER_PREFLIGHT_ONLY');
 assert.equal(await fs.readFile(file,'utf8'),'fixture baseline');
 assert.throws(()=>configureProductionWorker({env:{...env,HMP_WORKER_MODE:'mutations'},providerRequest}),/WORKER_EXCLUSIVE_LEASE_PROVIDER_REQUIRED/);
 // A mutation request cannot reach storage in the preflight-only worker.
 await denied(client('production_apply_file_plan',{site:SITE,path:rel,plan_id:'9f9b9f90-1111-4111-8111-111111111111',approval_sha256:'a'.repeat(64),receipt:'fixture'},actor),'WORKER_PREFLIGHT_ONLY');
 assert.equal(await fs.readFile(file,'utf8'),'fixture baseline');
 assert.throws(()=>configureProductionWorker({env:{...env,HMP_WORKER_DURABLE_STATE_CONFIRMED:'false'},providerRequest}),/WORKER_DURABLE_STATE_REQUIRED/);
});

test('private state probe strictly bounds concurrent marker creation and preserves uncertainty',async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-state-probe-cap-'));t.after(()=>fs.rm(root,{recursive:true,force:true}));await fs.chmod(root,0o700);
 const storage={stateDir:root,privateState:()=>fs.lstat(root),scope:async()=>({identity:'b'.repeat(64)}),preflight:async()=>({local_access_checks_passed:true,website_changed:false,write_access_verified:false})};
 const a=createProductionStateProbe({storage,now:()=>now}),b=createProductionStateProbe({storage,now:()=>now}),args={site:SITE,path:'assets/canary.txt'};
 // Leave two slots available, then race three worker instances across them.
 const dir=path.join(root,'worker-state-probes');await fs.mkdir(dir,{mode:0o700});
 for(let i=0;i<62;i++)await fs.writeFile(path.join(dir,'slot-'+i.toString(16).padStart(2,'0')),'retained marker',{mode:0o600});
 const results=await Promise.allSettled([a,b,a].map(fn=>fn('production_state_probe_begin',args,SUB)));
 const ok=results.filter(v=>v.status==='fulfilled'),failed=results.filter(v=>v.status==='rejected');
 assert.equal(ok.length,2);assert.equal(failed.length,1);assert.equal(failed[0].reason.code,'PRIVATE_STATE_PROBE_CAPACITY_REQUIRES_REVIEW');
 assert.equal((await fs.readdir(dir)).length,64);
 assert.notEqual(ok[0].value.probe_id,ok[1].value.probe_id);
 const marker=ok[0].value,exact={...args,probe_id:marker.probe_id,probe_sha256:marker.probe_sha256};
 await denied(b('production_state_probe_verify',exact,'wrong-owner'),'PRIVATE_STATE_PROBE_TARGET_MISMATCH');
 const expired=createProductionStateProbe({storage,now:()=>now+7*86400+1});
 await denied(expired('production_state_probe_verify',exact,SUB),'PRIVATE_STATE_PROBE_EXPIRED_OR_INVALID');
 assert.equal(await fs.readFile(path.join(dir,'slot-00'),'utf8'),'retained marker');
});

test('unconfigured worker startup exposes only redacted setup-required responses and no dispatch',async t=>{
 const {server,ready,mode}=productionWorkerStartup({env:{HMP_WORKER_HOSTINGER_API_TOKEN:'synthetic-must-not-leak',HMP_WORKER_MODE:'mutations'}});
 assert.equal(ready,false);assert.equal(mode,'disabled');
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>new Promise(resolve=>server.close(resolve)));
 const request=(method,path)=>new Promise((resolve,reject)=>{
  const r=http.request({hostname:'127.0.0.1',port:server.address().port,path,method,headers:{Connection:'close'}},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}))});r.on('error',reject);r.end();
 });
 const health=await request('GET','/healthz');assert.equal(health.status,503);assert.equal(health.headers['cache-control'],'no-store');
 assert.deepEqual(JSON.parse(health.text),{service:'Hostinger Manager Plus Worker',status:'setup_required',mode:'disabled',write_access_verified:false});
 const blocked=await request('POST','/v1/production');assert.equal(blocked.status,503);assert.deepEqual(JSON.parse(blocked.text),{error:'SETUP_REQUIRED'});
 assert.ok(!JSON.stringify([health,blocked]).includes('synthetic-must-not-leak'));
});
