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
import {configureProductionWorker} from '../src/production-worker.mjs';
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
 const configured=configureProductionWorker({env,providerRequest,now:()=>now});
 const s=configured.server;s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>new Promise(resolve=>s.close(resolve)));
 const request=async(url,opts)=>new Promise((resolve,reject)=>{
   assert.equal(url,endpoint);
   const r=http.request({hostname:'127.0.0.1',port:s.address().port,path:'/v1/production',method:'POST',headers:{...opts.headers,Host:'worker.example.test'}},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>res.statusCode===200?resolve(Buffer.concat(chunks)):reject(new GateError('UPSTREAM_HTTP_'+res.statusCode)));});r.on('error',reject);r.end(opts.body);
 });
 const client=createProductionTransport({issuer:manager+'/',privateJwk,kid:'fixture',routes:[{site:SITE,endpoint,subjects:[SUB]}],request,now:()=>now});
 const rel='assets/canary.txt',r=await client('production_preflight',{site:SITE,path:rel},actor);
 assert.equal(r.baseline_sha256,sha(Buffer.from('fixture baseline')));assert.equal(r.write_access_verified,false);
 assert.equal((await client('production_read_exact_text',{site:SITE,path:rel},actor)).content,'fixture baseline');
 await denied(client('production_prepare_delete',{site:SITE,path:rel,expected_sha256:r.baseline_sha256},actor),'WORKER_PREFLIGHT_ONLY');
 assert.equal(await fs.readFile(file,'utf8'),'fixture baseline');
 assert.throws(()=>configureProductionWorker({env:{...env,HMP_WORKER_MODE:'mutations'},providerRequest}),/WORKER_EXCLUSIVE_LEASE_PROVIDER_REQUIRED/);
 // A mutation request cannot reach storage in the preflight-only worker.
 await denied(client('production_apply_file_plan',{site:SITE,path:rel,plan_id:'9f9b9f90-1111-4111-8111-111111111111',approval_sha256:'a'.repeat(64),receipt:'fixture'},actor),'WORKER_PREFLIGHT_ONLY');
 assert.equal(await fs.readFile(file,'utf8'),'fixture baseline');
 assert.throws(()=>configureProductionWorker({env:{...env,HMP_WORKER_DURABLE_STATE_CONFIRMED:'false'},providerRequest}),/WORKER_DURABLE_STATE_REQUIRED/);
});
