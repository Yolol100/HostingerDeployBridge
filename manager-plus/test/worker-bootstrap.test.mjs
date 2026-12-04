import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {once} from 'node:events';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {createBootstrapWorker} from '../src/worker-bootstrap.mjs';
import {sha} from '../src/security.mjs';

test('temporary bootstrap checks only exact file hash, private persistence across instances and restore; production dispatch stays disabled',async t=>{
 const homeBase=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-bootstrap-'));t.after(()=>fs.rm(homeBase,{recursive:true,force:true}));
 const account='fixture',parent='example.test',site='test.example.test',home=path.join(homeBase,account),parentRoot=path.join(home,'domains',parent,'public_html'),root=path.join(parentRoot,'test');
 await fs.mkdir(root,{recursive:true,mode:0o755});const original=Buffer.from('fixture index');await fs.writeFile(path.join(root,'index.php'),original,{mode:0o644});
 const key=generateKeyPairSync('rsa',{modulusLength:2048}),now=100000,url='https://worker.example.test',aud=url+'/v1/bootstrap';
 const config={public_url:url,account,site,parent,root,parentRoot,file:'index.php',expected_size:original.length,public_jwk:key.publicKey.export({format:'jwk'}),expires_at:now+3600};
 let server=createBootstrapWorker({config,now:()=>now,homeBase}).server;
 async function start(){server.listen(0,'127.0.0.1');await once(server,'listening')}
 async function close(){await new Promise(resolve=>server.close(resolve))}
 await start();t.after(()=>{if(server.listening)return close()});
 const request=(action,extras={},opts={})=>new Promise((resolve,reject)=>{
  const data=Buffer.from(JSON.stringify({action,aud,iat:now,exp:now+30,nonce:randomUUID(),...extras}));
  const sig=sign('RSA-SHA256',data,key.privateKey).toString('base64url');
  const req=http.request({hostname:'127.0.0.1',port:server.address().port,path:opts.path??'/v1/bootstrap',method:'POST',headers:{Host:'worker.example.test',Connection:'close','Content-Type':'application/json','Content-Length':data.length,...(opts.unsigned?{}:{'X-HMP-Signature':sig})}},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({http:res.statusCode,...JSON.parse(Buffer.concat(chunks).toString())}))});req.on('error',reject);req.end(data);
 });
 assert.equal((await request('begin',{}, {unsigned:true})).http,401);
 assert.equal((await request('begin',{aud:'https://different.example.test/v1/bootstrap'})).http,401);
 assert.equal((await request('begin',{path:'wp-config.php'})).http,401);
 assert.equal((await request('begin',{}, {path:'/v1/production'})).http,503);
 const first=await request('begin');assert.equal(first.http,200);assert.equal(first.site_file_sha256,sha(original));assert.equal(first.same_filesystem,true);assert.equal(first.write_access_verified,false);assert.equal(first.persistence_observed,false);
 assert.equal((await request('begin')).error,'BOOTSTRAP_ALREADY_STARTED');
 const exact={marker_sha256:first.marker_sha256};
 assert.equal((await request('verify',exact)).persistence_observed,false);
 assert.equal((await request('restore',exact)).error,'BOOTSTRAP_RESTART_REQUIRED');
 await close();server=createBootstrapWorker({config,now:()=>now,homeBase}).server;await start();
 assert.equal((await request('verify',{marker_sha256:'0'.repeat(64)})).error,'BOOTSTRAP_MARKER_DIGEST_MISMATCH');
 const verified=await request('verify',exact);assert.equal(verified.persistence_observed,true);assert.equal(verified.replica_sharing_verified,false);
 const restored=await request('restore',exact);assert.equal(restored.private_restore_verified,true);assert.equal(restored.website_changed,false);
 assert.deepEqual(await fs.readFile(path.join(root,'index.php')),original);
 assert.equal((await request('begin')).error,'BOOTSTRAP_ALREADY_STARTED');
 assert.equal((await fs.stat(path.join(home,'.hmp-worker-bootstrap-v1','restore-receipt.json'))).mode&0o777,0o600);
});
