import test from 'node:test';
import assert from 'node:assert/strict';
import {createHostingerTusTransport} from '../src/native-file-upload.mjs';
import {sha,GateError} from '../src/security.mjs';
const bytes=Buffer.from('fixture content'),old=sha(Buffer.from('prior version')),site='test.example.test';
const payload={site,path:'assets/canary.txt',parent:'example.test',username:'fixture_account',provider_path:'test/assets/canary.txt',data:bytes,sha256:sha(bytes),baseline_sha256:old,approval_sha256:'a'.repeat(64)};
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
function fixture({grantPatch={},creds={},offset=String(bytes.length),failPatch=false,loseAt=0,readback}={}){
 const calls=[];let held=0,releases=0,authorization=0;
 const upload=createHostingerTusTransport({token:'synthetic-provider-token',allowedHosts:['uploads.example.test'],authorizeTarget:async(target,binding)=>{
  authorization++;assert.equal(target.provider_path,payload.provider_path);assert.ok(Object.isFrozen(target));
  return {target_sha256:binding,approval_consumed:true,baseline_verified:true,root_isolation_verified:true,backup_durable:true,backup_sha256:old,assertHeld:async()=>++held!==loseAt,release:async()=>{releases++;return true},readback:async()=>readback??{sha256:sha(bytes),size_bytes:bytes.length,exact_bytes_verified:true},...grantPatch};
 },requestCredentials:async(url,opts)=>{calls.push({type:'credentials',url,opts});return {url:'https://uploads.example.test/upload',auth_key:'fixture-auth',rest_auth_key:'fixture-rest',...creds}},request:async(url,opts)=>{
  calls.push({type:opts.method,url,opts});
  if(opts.method==='PATCH'){if(failPatch)throw Error('synthetic secret');return {uploadOffset:offset,body:Buffer.alloc(0)}}
  return Buffer.alloc(0);
 }});
 return {upload,calls,releases:()=>releases,authorization:()=>authorization};
}
test('native HTTPS upload uses official credentials and TUS create/PATCH on exact scoped path with verified readback',async()=>{
 const f=fixture(),r=await f.upload(payload);
 assert.equal(r.status,'NATIVE_UPLOAD_EXACT_READBACK_VERIFIED');assert.equal(f.releases(),1);
 assert.deepEqual(f.calls.map(x=>x.type),['credentials','POST','PATCH']);
 assert.equal(f.calls[0].url,'https://developers.hostinger.com/api/hosting/v1/files/upload-urls');
 assert.deepEqual(JSON.parse(f.calls[0].opts.body),{username:payload.username,domain:payload.parent});
 for(const x of f.calls.slice(1)){assert.equal(x.url,'https://uploads.example.test/upload/test/assets/canary.txt?override=true');assert.equal(x.opts.headers['X-Auth'],'fixture-auth');assert.equal(x.opts.headers['X-Auth-Rest'],'fixture-rest');assert.equal(x.opts.headers.Authorization,undefined);assert.equal(x.opts.headers['Tus-Resumable'],'1.0.0')}
 assert.deepEqual(f.calls[1].opts.statuses,[201]);assert.deepEqual(f.calls[2].opts.statuses,[204]);assert.deepEqual(f.calls[2].opts.body,bytes);assert.equal(f.calls[2].opts.captureUploadOffset,true);
 assert.ok(!JSON.stringify(r).includes('fixture-auth'));
});
test('authorization, exact payload, baseline and durable backup are mandatory before credentials',async()=>{
 for(const grantPatch of [{approval_consumed:false},{baseline_verified:false},{root_isolation_verified:false},{target_sha256:'b'.repeat(64)},{backup_durable:false},{backup_sha256:'b'.repeat(64)}]){
  const f=fixture({grantPatch});await denied(f.upload(payload),Object.keys(grantPatch)[0].startsWith('backup')?'NATIVE_UPLOAD_BACKUP_REQUIRED':'NATIVE_UPLOAD_AUTHORIZATION_REQUIRED');assert.equal(f.calls.length,0);assert.equal(f.releases(),1);
 }
 for(const patch of [{path:'../outside.txt'},{path:'wp-config.php'},{provider_path:'other.txt'},{sha256:'b'.repeat(64)}]){
  const f=fixture();await assert.rejects(f.upload({...payload,...patch}),GateError);assert.equal(f.authorization(),0);
 }
 const f=fixture({loseAt:1});await denied(f.upload(payload),'NATIVE_UPLOAD_LEASE_NOT_HELD');assert.equal(f.calls.length,0);
});
test('unsafe upload endpoints never receive credentials or bytes',async()=>{
 for(const url of ['http://uploads.example.test/upload','https://evil.example.test/upload','https://uploads.example.test/upload?x=1','https://uploads.example.test/%2e%2e/upload','https://uploads.example.test:8443/upload']){
  const f=fixture({creds:{url}});await assert.rejects(f.upload(payload),GateError);assert.deepEqual(f.calls.map(x=>x.type),['credentials']);assert.equal(f.releases(),1);
 }
});
test('uncertain POST/PATCH, lease loss and mismatched readback do not retry or claim success',async()=>{
 for(const options of [{offset:'0'},{failPatch:true},{loseAt:3},{readback:{sha256:payload.sha256,size_bytes:bytes.length,exact_bytes_verified:false}}]){
  const f=fixture(options);await denied(f.upload(payload),'NATIVE_UPLOAD_UNCERTAIN_RECONCILE_NO_RETRY');
  assert.equal(f.calls.filter(x=>x.type==='POST').length,1);assert.ok(f.calls.filter(x=>x.type==='PATCH').length<=1);assert.equal(f.releases(),1);
 }
});
