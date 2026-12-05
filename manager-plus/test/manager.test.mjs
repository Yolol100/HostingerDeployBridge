import test from 'node:test';
import http from 'node:http';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {generateKeyPairSync,sign} from 'node:crypto';
import {once} from 'node:events';
import {sha,relative,filePath,publicIPv4,safeUrl,createVerifier,GateError} from '../src/security.mjs';
import {HostingerProvider} from '../src/provider.mjs';
import {ScopedStorage,stagingPolicies} from '../src/core.mjs';
import {createServer,handler,TOOLS,configure} from '../src/server.mjs';

const SITE='test.example.test',PARENT='example.test',REL='themes/example/style.css',SUB='owner-1';
const old=Buffer.from('body { color: red; }\r\n'),next=Buffer.from('body { color: blue; }\n');
async function fixture(t,options={}){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-fixture-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const parentRoot=path.join(dir,'public_html'),root=path.join(parentRoot,'test'),stateDir=path.join(dir,'private-state');
 await fs.mkdir(path.join(root,'themes/example'),{recursive:true,mode:0o755});await fs.mkdir(stateDir,{mode:0o700});
 const full=path.join(root,REL);await fs.writeFile(full,old,{mode:0o640});
 const record={domain:SITE,parent:PARENT,root,parentRoot,relativeRoot:'test',account:'synthetic',order:1,type:'wordpress'};
 let current={...record},cacheCalls=0;
 const provider={resolve:async s=>{if(s===SITE)return {...current};if(s===PARENT)return {...record,domain:PARENT,root:parentRoot,relativeRoot:''};throw new GateError('SITE_NOT_FOUND_OR_AMBIGUOUS');},websites:async()=>[{domain:PARENT,root:parentRoot,type:'wordpress',account:'synthetic',order:1}],subdomains:async()=>[record],clearCache:async()=>({status:'PROVIDER_CACHE_CLEAR_ACKNOWLEDGED',calls:++cacheCalls}),preview:async()=>({preview_only:true}),listFiles:async()=>({items:[]})};
 const policies=stagingPolicies([{site:SITE,parent:PARENT,root,prefixes:['themes/example'],allowCreate:options.allowCreate??true,allowCache:options.allowCache??true}]);
 const storage=new ScopedStorage({provider,policies,stateDir:options.stateDir??stateDir,enabled:options.enabled??true,downloadHosts:['files.example.test'],download:async()=>next,now:options.now??(()=>Date.now())});
 const prep=async()=>storage.prepare(SUB,SITE,REL,'replace',next);
 const args=p=>({site:p.site,path:p.path,plan_id:p.plan_id,approval_sha256:p.approval_sha256});
 return {dir,parentRoot,root,stateDir,full,provider,policies,storage,prep,args,changeMapping:r=>{current={...current,...r}},cache:()=>cacheCalls};
}
function rejects(p,code){return assert.rejects(p,e=>e instanceof GateError&&e.code===code);}

test('existing file: exact backup, apply, mode preservation and rollback',async t=>{
 const f=await fixture(t);const p=await f.prep();assert.deepEqual(await fs.readFile(f.full),old);assert.equal(p.before_sha256,sha(old));assert.deepEqual(await fs.readFile(path.join(f.stateDir,p.plan_id,'old.bin')),old);
 const a=await f.storage.apply(SUB,f.args(p));assert.equal(a.status,'APPLIED_BYTES_AND_MODE_VERIFIED');assert.deepEqual(await fs.readFile(f.full),next);assert.equal((await fs.stat(f.full)).mode&0o777,0o640);
 assert.equal((await f.storage.rollback(SUB,f.args(p))).status,'ROLLED_BACK_VERIFIED');assert.deepEqual(await fs.readFile(f.full),old);assert.equal((await fs.stat(f.full)).mode&0o777,0o640);
});
test('new attachment: create without clobber and rollback only own file',async t=>{
 const f=await fixture(t),rel='themes/example/new.css',full=path.join(f.root,rel);const p=await f.storage.prepareAttachment(SUB,{site:SITE,path:rel,operation:'create',file:{file_id:'file-example',download_url:'https://files.example.test/signed'}});
 await assert.rejects(fs.stat(full),{code:'ENOENT'});await f.storage.apply(SUB,f.args(p));assert.deepEqual(await fs.readFile(full),next);await f.storage.rollback(SUB,f.args(p));await assert.rejects(fs.stat(full),{code:'ENOENT'});
});
test('file intake computes digest without writing a website',async t=>{const f=await fixture(t);const r=await f.storage.inspectAttachment({file_id:'file-example',download_url:'https://files.example.test/file',file_name:'../ignore.css'});assert.equal(r.sha256,sha(next));assert.equal(r.website_changed,false);assert.deepEqual(await fs.readFile(f.full),old);});
test('exact UTF-8 edit preserves CRLF readback and checks expected hash',async t=>{const f=await fixture(t),r=await f.storage.readText(SITE,REL);assert.equal(r.content,old.toString());assert.equal(r.sha256,sha(old));await rejects(f.storage.prepareText(SUB,{site:SITE,path:REL,expected_sha256:'0'.repeat(64),text:'replacement'}),'BASELINE_DIGEST_MISMATCH');const p=await f.storage.prepareText(SUB,{site:SITE,path:REL,expected_sha256:r.sha256,text:'replacement'});await f.storage.apply(SUB,f.args(p));assert.equal(await fs.readFile(f.full,'utf8'),'replacement');});
test('production and unapproved prefixes are denied',async t=>{const f=await fixture(t);await rejects(f.storage.prepare(SUB,PARENT,REL,'replace',next),'STAGING_POLICY_OR_MAPPING_MISMATCH');await rejects(f.storage.prepare(SUB,SITE,'other/style.css','replace',next),'FILE_OUTSIDE_APPROVED_PREFIX');});
test('unsafe paths are rejected',()=>{for(const p of ['../a.css','/a.css','a//b.css','a\\b.css','a/%2e%2e/b.css','a/.env','a/wp-config.php','a/private.key','a/backup/a.css','a/../b.css','a/node_modules/a.js'])assert.throws(()=>filePath(p),GateError);});
test('no operation without verified write configuration',async t=>{const f=await fixture(t,{enabled:false});await rejects(f.prep(),'LOCAL_WRITES_NOT_ENABLED');});
test('create cannot overwrite an existing file',async t=>{const f=await fixture(t);await rejects(f.storage.prepare(SUB,SITE,REL,'create',next),'CREATE_NOT_ALLOWED_OR_FILE_EXISTS');});
test('create policy is enforced',async t=>{const f=await fixture(t,{allowCreate:false});await rejects(f.storage.prepare(SUB,SITE,'themes/example/new.css','create',next),'CREATE_NOT_ALLOWED_OR_FILE_EXISTS');});
test('no-op and missing replacements fail',async t=>{const f=await fixture(t);await rejects(f.storage.prepare(SUB,SITE,REL,'replace',old),'NO_CHANGE');await rejects(f.storage.prepare(SUB,SITE,'themes/example/missing.css','replace',next),'REPLACE_REQUIRES_EXISTING_FILE');});
test('external baseline change blocks apply',async t=>{const f=await fixture(t);const p=await f.prep();await fs.writeFile(f.full,'third-party');await rejects(f.storage.apply(SUB,f.args(p)),'BASELINE_CHANGED_AFTER_PLAN');assert.equal(await fs.readFile(f.full,'utf8'),'third-party');});
test('unexpected new file blocks create plan',async t=>{const f=await fixture(t);const rel='themes/example/new.css';const p=await f.storage.prepare(SUB,SITE,rel,'create',next);await fs.writeFile(path.join(f.root,rel),'other');await rejects(f.storage.apply(SUB,f.args(p)),'BASELINE_CHANGED_AFTER_PLAN');});
test('permission drift blocks apply',async t=>{const f=await fixture(t);const p=await f.prep();await fs.chmod(f.full,0o600);await rejects(f.storage.apply(SUB,f.args(p)),'BASELINE_CHANGED_AFTER_PLAN');});
test('rollback will not clobber subsequent edits',async t=>{const f=await fixture(t);const p=await f.prep();await f.storage.apply(SUB,f.args(p));await fs.writeFile(f.full,'another edit');await rejects(f.storage.rollback(SUB,f.args(p)),'ROLLBACK_CONFLICT');assert.equal(await fs.readFile(f.full,'utf8'),'another edit');});
test('plan is tied to owner, exact target and digest',async t=>{const f=await fixture(t);const p=await f.prep();await rejects(f.storage.apply('other-owner',f.args(p)),'PLAN_OWNER_OR_TARGET_MISMATCH');await rejects(f.storage.apply(SUB,{...f.args(p),path:'themes/example/other.css'}),'PLAN_OWNER_OR_TARGET_MISMATCH');await rejects(f.storage.apply(SUB,{...f.args(p),approval_sha256:'0'.repeat(64)}),'EXACT_PLAN_APPROVAL_REQUIRED');});
test('changed provider root blocks apply',async t=>{const f=await fixture(t);const p=await f.prep();f.changeMapping({root:f.parentRoot});await rejects(f.storage.apply(SUB,f.args(p)),'STAGING_POLICY_OR_MAPPING_MISMATCH');});
test('backup corruption blocks apply',async t=>{const f=await fixture(t);const p=await f.prep();await fs.writeFile(path.join(f.stateDir,p.plan_id,'old.bin'),'corrupt');await rejects(f.storage.apply(SUB,f.args(p)),'BACKUP_CORRUPT');});
test('payload corruption blocks apply',async t=>{const f=await fixture(t);const p=await f.prep();await fs.writeFile(path.join(f.stateDir,p.plan_id,'new.bin'),'corrupt');await rejects(f.storage.apply(SUB,f.args(p)),'PAYLOAD_CHANGED_AFTER_PLAN');});
test('expired plan blocks apply',async t=>{let now=1000;const f=await fixture(t,{now:()=>now});const p=await f.prep();now+=3600001;await rejects(f.storage.apply(SUB,f.args(p)),'PLAN_NOT_PREPARED_OR_EXPIRED');});
test('applied plan cannot be replayed',async t=>{const f=await fixture(t);const p=await f.prep();await f.storage.apply(SUB,f.args(p));await rejects(f.storage.apply(SUB,f.args(p)),'PLAN_NOT_PREPARED_OR_EXPIRED');});
test('stale release lock is not removed automatically',async t=>{const f=await fixture(t);const p=await f.prep();const lock=path.join(f.stateDir,'lock-'+sha(f.root));await fs.mkdir(lock,{mode:0o700});await rejects(f.storage.apply(SUB,f.args(p)),'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR');assert.ok((await fs.stat(lock)).isDirectory());});
test('symlink and hardlink destinations are refused',async t=>{const f=await fixture(t);const other=path.join(f.dir,'other.css');await fs.writeFile(other,old);await fs.unlink(f.full);await fs.symlink(other,f.full);await rejects(f.prep(),'UNSAFE_TARGET_FILE');await fs.unlink(f.full);await fs.link(other,f.full);await rejects(f.prep(),'UNSAFE_TARGET_FILE');});
test('symlink parent directory refused',async t=>{const f=await fixture(t);const dest=path.join(f.dir,'other-dir');await fs.mkdir(dest);await fs.symlink(dest,path.join(f.root,'themes/example/link'));await rejects(f.storage.prepare(SUB,SITE,'themes/example/link/new.css','create',next),'UNSAFE_DIRECTORY');});
test('private state must be outside public root and owner-only',async t=>{const f=await fixture(t);f.storage.stateDir=path.join(f.root,'state');await fs.mkdir(f.storage.stateDir,{mode:0o700});await rejects(f.prep(),'STATE_DIRECTORY_IN_WEB_ROOT');f.storage.stateDir=f.stateDir;await fs.chmod(f.stateDir,0o755);await rejects(f.prep(),'STATE_DIRECTORY_NOT_PRIVATE');});
test('uncertain mutation retains lock and recovery state',async t=>{const f=await fixture(t);const p=await f.prep();f.storage.put=async()=>{throw new Error('simulated interrupted apply');};await rejects(f.storage.apply(SUB,f.args(p)),'RECOVERY_REQUIRED_DO_NOT_RETRY');assert.equal((await f.storage.status(SUB,f.args(p))).status,'recovery_required');await rejects(f.storage.apply(SUB,f.args(p)),'SITE_RELEASE_LOCKED_RECONCILE_WITH_OPERATOR');assert.deepEqual(await fs.readFile(f.full),old);});
test('cache only exact approved staging, not production',async t=>{const f=await fixture(t);await rejects(f.storage.clearCache(SITE,PARENT),'CONFIRM_EXACT_SITE');await rejects(f.storage.clearCache(PARENT,PARENT),'STAGING_POLICY_OR_MAPPING_MISMATCH');assert.equal(f.cache(),0);await f.storage.clearCache(SITE,SITE);assert.equal(f.cache(),1);});
test('cache policy denied',async t=>{const f=await fixture(t,{allowCache:false});await rejects(f.storage.clearCache(SITE,SITE),'CACHE_NOT_AUTHORIZED');});
test('download origins, credentials, IP literals and DNS address classes',()=>{for(const url of ['http://files.example.test/a','https://evil.test/a','https://files.example.test.evil.test/a','https://user@files.example.test/a','https://files.example.test:8443/a','https://127.0.0.1/a','https://files.example.test/a#frag','https://files.example.test\\evil.test'])assert.throws(()=>safeUrl(url,['files.example.test']),GateError);assert.equal(safeUrl('https://files.example.test/a?sig=example',['files.example.test']).hostname,'files.example.test');for(const ip of ['127.0.0.1','10.1.2.3','169.254.169.254','172.16.0.1','192.168.0.1','100.64.0.1','198.18.0.1','0.0.0.0','::1','224.0.0.1'])assert.equal(publicIPv4(ip),false);assert.equal(publicIPv4('8.8.8.8'),true);});

test('provider exact routing and full pagination',async()=>{const calls=[];const root='/home/example/domains/example.test/public_html';const website={domain:PARENT,username:'synthetic',order_id:1,is_enabled:true,root_directory:root,website_type:'wordpress'};const p=new HostingerProvider({token:'synthetic-test-token',orders:[1],request:async(raw,options)=>{const u=new URL(raw);calls.push({u,options});if(u.pathname.endsWith('/websites')){const page=Number(u.searchParams.get('page'));return {data:[page===1?website:{...website,domain:'other.test',root_directory:'/home/example/domains/other.test/public_html'}],meta:{current_page:page,total:2}};}if(u.pathname.endsWith('/subdomains'))return [{domain:SITE,root_directory:root+'/test'}];if(u.pathname.endsWith('/files/content'))return {path:'test/'+REL,from_line:0,total_lines:1,size_bytes:old.length,content:old.toString()};if(u.pathname.endsWith('/files'))return {path:'test/themes/example',items:[],total_items:0,offset:0};if(u.pathname.endsWith('/cache/clear'))return null;throw Error('unexpected');}});const r=await p.resolve(SITE);assert.equal(r.relativeRoot,'test');assert.equal(r.parent,PARENT);assert.equal((await p.preview(r,REL)).preview_only,true);await p.listFiles(r,'themes/example');await p.clearCache(r);const last=calls.at(-1);assert.equal(last.options.method,'DELETE');assert.equal(last.u.searchParams.get('directory'),'test');assert.equal(last.u.hostname,'developers.hostinger.com');assert.equal(calls[1].u.searchParams.get('page'),'2');});
test('provider blocks cross-order and incomplete inventory',async()=>{for(const data of [{data:[{domain:PARENT,order_id:2,is_enabled:true}],meta:{current_page:1,total:1}},{data:[],meta:{current_page:1,total:2}}]){const p=new HostingerProvider({token:'synthetic-test-token',orders:[1],request:async()=>data});await assert.rejects(p.websites(),GateError);}});
test('empty provider text response is not treated as original bytes',async()=>{const p=new HostingerProvider({token:'synthetic-test-token',orders:[1],request:async()=>({})});await rejects(p.preview({parent:PARENT,relativeRoot:'test',account:'synthetic'},REL),'NO_VERIFIED_TEXT_PREVIEW');});

const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});const jwk={...publicKey.export({format:'jwk'}),kid:'key-1',alg:'RS256',use:'sig'};const ISSUER='https://id.example.test',AUD='https://bridge.example.test/mcp',NOW=100000;
function token(overrides={},header={}){const h=Buffer.from(JSON.stringify({alg:'RS256',kid:'key-1',typ:'at+jwt',...header})).toString('base64url');const p=Buffer.from(JSON.stringify({iss:ISSUER,aud:AUD,sub:SUB,exp:NOW+600,scope:'hosting:read hosting:stage',...overrides})).toString('base64url');return 'Bearer '+h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),privateKey).toString('base64url');}
function verifier(){return createVerifier({issuer:ISSUER,audience:AUD,allowedSubjects:[SUB],jwksUrl:ISSUER+'/jwks',fetchJwks:async()=>({keys:[jwk]}),now:()=>NOW});}
test('OAuth validates real signed RSA token and scopes',async()=>{const a=await verifier()(token());assert.equal(a.subject,SUB);assert.equal(a.scopes.has('hosting:stage'),true);});
test('OAuth rejects missing, tampered, wrong subject, audience, issuer, time and algorithm',async()=>{const v=verifier();for(const t of [null,'Bearer bogus',token({sub:'intruder'}),token({aud:'https://wrong.test/mcp'}),token({aud:[AUD,'https://other.test/mcp']}),token({iss:'https://wrong.test'}),token({exp:NOW}),token({nbf:NOW+1}),token({scope:'other'}),token({}, {alg:'none'}),token({}, {kid:'unknown'}),token({}, {jku:'https://evil.test'}),token().replace(/\.[A-Za-z0-9_-]+$/,'.AA')])await assert.rejects(v(t),GateError);});
test('MCP tool metadata includes complete attachment fields and OAuth write scopes',()=>{for(const name of ['prepare_attachment','inspect_attachment']){const t=TOOLS.find(x=>x.name===name);assert.deepEqual(t._meta['openai/fileParams'],['file']);assert.deepEqual(t.inputSchema.properties.file.required,['download_url','file_id']);assert.deepEqual(Object.keys(t.inputSchema.properties.file.properties),['download_url','file_id','mime_type','file_name']);}assert.equal(TOOLS.find(x=>x.name==='apply_file_plan').annotations.destructiveHint,true);assert.deepEqual(TOOLS.find(x=>x.name==='apply_file_plan').securitySchemes[0].scopes,['hosting:read','hosting:stage']);});

async function request(url,{method='GET',headers={},body}={}){return new Promise((resolve,reject)=>{const req=http.request(url,{method,headers},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>{const raw=Buffer.concat(chunks).toString('utf8');resolve({status:res.statusCode,headers:res.headers,json:async()=>JSON.parse(raw)});});});req.on('error',reject);req.end(body);});}
test('real local HTTP MCP handshake, OAuth, direct attachment, apply and rollback',async t=>{
 const f=await fixture(t);const server=createServer({publicUrl:'https://bridge.example.test',issuer:ISSUER,authenticate:verifier(),invoke:handler(f)});server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>new Promise(r=>server.close(r)));const url='http://127.0.0.1:'+server.address().port;
 const headers={host:'bridge.example.test','content-type':'application/json',accept:'application/json, text/event-stream',authorization:token()};let i=0;
 async function rpc(method,params,changes={}){const res=await request(url+'/mcp',{method:'POST',headers:{...headers,...changes},body:JSON.stringify({jsonrpc:'2.0',id:++i,method,params})});return {status:res.status,body:await res.json()};}
 const meta=await request(url+'/.well-known/oauth-protected-resource/mcp',{headers:{host:'bridge.example.test'}});assert.equal((await meta.json()).resource,AUD);
 assert.equal((await rpc('initialize',{protocolVersion:'2025-11-25'})).body.result.protocolVersion,'2025-11-25');assert.equal((await rpc('tools/list',{})).body.result.tools.length,TOOLS.length);
 assert.equal((await rpc('tools/call',{name:'list_websites',arguments:{query:'example'}})).body.result.structuredContent.total,1);
 const hosts=f.storage.downloadHosts;f.storage.downloadHosts=[];
 const incoming=await rpc('tools/call',{name:'inspect_attachment',arguments:{file:{file_id:'example-private-id',download_url:'https://files.oaiusercontent.com/example-private-path?sig=example-private-sig'}}});
 f.storage.downloadHosts=hosts;
 assert.equal(incoming.body.result.isError,true);
 assert.deepEqual(incoming.body.result.structuredContent,{status:'BLOCKED_OR_FAILED',reason:'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED',attachment_diagnostic:{link_format:'https',host_class:'openai_files',configured_origin:false}});
 assert.doesNotMatch(JSON.stringify(incoming.body),/example-private|oaiusercontent/);
 const plan=await rpc('tools/call',{name:'prepare_attachment',arguments:{site:SITE,path:REL,operation:'replace',file:{file_id:'file-example',download_url:'https://files.example.test/signed'}}});assert.equal(plan.body.result.structuredContent.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');assert.deepEqual(await fs.readFile(f.full),old);
 const args=f.args(plan.body.result.structuredContent);const denied=await rpc('tools/call',{name:'apply_file_plan',arguments:args},{authorization:token({scope:'hosting:read'})});assert.equal(denied.status,403);
 assert.equal((await rpc('tools/call',{name:'apply_file_plan',arguments:args})).body.result.structuredContent.status,'APPLIED_BYTES_AND_MODE_VERIFIED');assert.deepEqual(await fs.readFile(f.full),next);
 assert.equal((await rpc('tools/call',{name:'rollback_file_plan',arguments:args})).body.result.structuredContent.status,'ROLLED_BACK_VERIFIED');assert.deepEqual(await fs.readFile(f.full),old);
 assert.equal((await rpc('tools/list',{}, {authorization:'Bearer invalid'})).status,401);assert.equal((await rpc('tools/list',{}, {host:'evil.test'})).status,403);assert.equal((await rpc('tools/list',{}, {origin:'https://evil.test'})).status,403);assert.equal((await rpc('tools/list',{}, {accept:'application/json'})).status,406);assert.equal((await rpc('unknown',{})).body.error.code,-32601);
});
test('unconfigured runtime exposes no MCP tools',async t=>{const s=createServer({publicUrl:'https://bridge.example.test',ready:false,authenticate:async()=>{throw Error('must not run')},invoke:async()=>{throw Error('must not run')}});s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>new Promise(r=>s.close(r)));const url='http://127.0.0.1:'+s.address().port;assert.equal((await request(url+'/healthz',{headers:{host:'bridge.example.test'}})).status,503);assert.equal((await request(url+'/mcp',{method:'POST',headers:{host:'bridge.example.test'},body:'{}'})).status,503);assert.throws(()=>configure({}));});

test('disabled attachment download reports only fixed diagnostic categories without touching disk or network',async t=>{
 const f=await fixture(t);
 f.storage.downloadHosts=[];
 f.storage.download=async()=>assert.fail('must not fetch');
 const attempts=[
  ['https://files.oaiusercontent.com/SECRET_PATH?token=SECRET_QUERY','https','openai_files'],
  ['https://secret-subdomain.oaiusercontent.com/SECRET_PATH','https','other_openai_file_domain'],
  ['https://SECRET_USER@files.oaiusercontent.com:9443/SECRET_PATH','has_credentials','openai_files'],
  ['https://files.oaiusercontent.com:9443/SECRET_PATH','nonstandard_port','openai_files'],
  ['http://files.oaiusercontent.com/SECRET_PATH','not_https','openai_files'],
  ['https://files.oaiusercontent.com.other.test/SECRET_PATH','https','other_domain'],
  ['https://127.0.0.1/SECRET_PATH','invalid_host','ip_literal'],
  ['SECRET_PATH','invalid','unavailable']
 ];
 for(const [download_url,link_format,host_class] of attempts) {
  await assert.rejects(f.storage.inspectAttachment({file_id:'SENSITIVE_ID',download_url}),err=>{
   assert.equal(err.code,'FILE_DOWNLOAD_ORIGINS_NOT_CONFIGURED');
   assert.deepEqual(err.attachmentDiagnostic,{link_format,host_class,configured_origin:false});
   assert.doesNotMatch(JSON.stringify(err.attachmentDiagnostic),/secret|sensitive|oaiusercontent/i);
   return true;
  });
 }
 assert.deepEqual(await fs.readdir(f.stateDir),[]);
 assert.deepEqual(await fs.readFile(f.full),old);
});

test('file references are opaque bounded tokens; rejected inputs cannot trigger a fetch',async t=>{
 const f=await fixture(t);
 const url='https://files.example.test/signed';
 let fetches=0;
 f.storage.download=async(raw,{hosts})=>{assert.deepEqual(hosts,['files.example.test']);assert.equal(raw,url);fetches++;return next;};
 const ref='file-service://asset/example.v1';
 const result=await f.storage.inspectAttachment({file_id:ref,download_url:url});
 assert.equal(result.sha256,sha(next));
 assert.doesNotMatch(JSON.stringify(result),/asset|signed/);
 const args={site:SITE,path:REL,operation:'replace',file:{file_id:ref,download_url:url}};
 const plan=await f.storage.prepareAttachment(SUB,args);
 assert.equal(plan.status,'PLAN_PREPARED_NO_WEBSITE_WRITE');
 assert.deepEqual(await fs.readFile(f.full),old);
 for(const file_id of [null,'',' ','file x','file\n','file\u0000','x'.repeat(513)]){
  const file={file_id,download_url:url};
  await assert.rejects(f.storage.inspectAttachment(file),{code:'INVALID_FILE_REFERENCE'});
  await assert.rejects(f.storage.prepareAttachment(SUB,{...args,file}),{code:'INVALID_FILE_REFERENCE'});
 }
 assert.equal(fetches,2);
});

test('optional synthetic attachment source probe exposes only a vetted hostname, never fetching',async t=>{
 const f=await fixture(t);
 f.storage.download=async()=>assert.fail('diagnostic must not fetch');
 const file_name='hmp-origin-probe-75f4b8a0b1d3ac702e5aa101.css';
 const probe={file_id:'',file_name,download_url:'https://example-files.oaiusercontent.com/DO_NOT_SHOW?secret=DO_NOT_SHOW'};
 await assert.rejects(f.storage.inspectAttachment(probe),{code:'INVALID_FILE_REFERENCE'});
 f.storage.attachmentSourceProbeName=file_name;
 const result=await f.storage.inspectAttachment(probe);
 assert.deepEqual(result,{status:'ATTACHMENT_SOURCE_PROBE_NO_FETCH',link_format:'https',host_class:'other_openai_file_domain',configured_origin:false,hostname:'example-files.oaiusercontent.com',file_reference_valid:false,website_changed:false});
 assert.doesNotMatch(JSON.stringify(result),/DO_NOT_SHOW|hmp-origin-probe|download_url/);
 const web=await f.storage.inspectAttachment({...probe,download_url:'https://attachments.example.net/private-path?sig=PRIVATE'});
 assert.equal(web.hostname,'attachments.example.net');
 assert.equal(web.configured_origin,false);
 assert.doesNotMatch(JSON.stringify(web),/private-path|PRIVATE/);
 for(const download_url of ['https://oaiusercontent.com.example.test/x','https://example.internal/x','https://xn--bcher-kva.example.net/x','https://name:secret@example-files.oaiusercontent.com/x','https://example-files.oaiusercontent.com:9443/x','https://example-files.oaiusercontent.com/#fragment','http://example-files.oaiusercontent.com/x','https://127.0.0.1/x']){
  assert.equal((await f.storage.inspectAttachment({...probe,download_url})).hostname,null);
 }
 await assert.rejects(f.storage.inspectAttachment({...probe,file_name:'other.css'}),{code:'INVALID_FILE_REFERENCE'});
 await assert.rejects(f.storage.prepareAttachment(SUB,{site:SITE,path:REL,operation:'replace',file:probe}),{code:'INVALID_FILE_REFERENCE'});
 assert.deepEqual(await fs.readdir(f.stateDir),[]);
 assert.deepEqual(await fs.readFile(f.full),old);
});

test('attachment diagnosis never adds a download origin and existing link rejection is preserved',async t=>{
 const f=await fixture(t);
 let fetches=0;
 f.storage.download=async(raw,{hosts})=>{safeUrl(raw,hosts);fetches++;return next;};
 const file={file_id:'file-fixture',download_url:'https://files.oaiusercontent.com/signed?sig=secret'};
 await assert.rejects(f.storage.inspectAttachment(file),err=>{
  assert.equal(err.code,'UNAPPROVED_HTTPS_ORIGIN');
  assert.deepEqual(err.attachmentDiagnostic,{link_format:'https',host_class:'openai_files',configured_origin:false});
  return true;
 });
 assert.equal(fetches,0);
 assert.equal((await f.storage.inspectAttachment({...file,download_url:'https://files.example.test/path?token=fixture'})).sha256,sha(next));
 assert.equal(fetches,1);
});
