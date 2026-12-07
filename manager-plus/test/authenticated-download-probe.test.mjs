import {Readable} from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {createHash} from 'node:crypto';
import {createServer,handler} from '../src/server.mjs';
import {createAuthenticatedDownloadProbe,SAVE_PROBE_NAME,STAGING_SAVE_NAME,STAGING_SAVE_FILE,PACKAGE_SAVE_NAME,PACKAGE_SAVE_FILE,SAVE_PREFIX} from '../src/authenticated-download-probe.mjs';
import {createDownloadGithubSubjectResolver} from '../src/oauth-issuer.mjs';

const origin='https://save.example.test', owner='1234', host=new URL(origin).host;
const actor={subject:owner,scopes:new Set(['hosting:read'])};
const expected='206836e72fd44a33398ee4f75588c3d58f0c190f05a4f1335f436cfa8f134ae2';
const digest=s=>createHash('sha256').update(s).digest('base64url');
async function setup(t,{subject=owner,enabled=true,readStagingCss,packageDownload,reuseBrowserSession=false,verifiedArchive}={}){
 let clock=0,exchanges=0,lastVerifier;
 const probe=createAuthenticatedDownloadProbe({owner,origin,githubClientId:'test-client',readStagingCss,packageDownload,reuseBrowserSession,verifiedArchive,now:()=>clock,
  resolveGithubSubject:async(code,verifier)=>{exchanges++;lastVerifier=verifier;assert.equal(code,'mock-code');return subject;}});
 const name=packageDownload?PACKAGE_SAVE_NAME:readStagingCss?STAGING_SAVE_NAME:SAVE_PROBE_NAME;
 const tool={name,description:'test',inputSchema:{type:'object',properties:{}}};
 const server=createServer({publicUrl:origin,issuer:origin,toolCatalog:enabled?[tool]:[],
  authenticate:async auth=>{if(auth!=='Bearer test')throw Error('auth');return actor;},
  invoke:handler({authenticatedSave:enabled?probe:undefined,authenticatedSaveTool:name}),authenticatedSave:enabled?probe:undefined,
  oauthHandler:(_req,res)=>res.writeHead(404,{'X-OAuth-Fallback':'yes'}).end()});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>server.close());
 const request=(path,method='GET',extra={},body)=>new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port:server.address().port,path,method,headers:{Host:host,...extra}},res=>{
   const chunks=[];res.on('data',x=>chunks.push(x));res.on('error',reject);res.on('aborted',()=>reject(Error('download interrupted')));res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));});
  req.on('error',reject);req.end(body);
 });
 const mcp=(auth,method='tools/call',params={name,arguments:{}})=>request('/mcp','POST',{
  Accept:'application/json, text/event-stream','Content-Type':'application/json',...(auth?{Authorization:auth}:{})},JSON.stringify({jsonrpc:'2.0',id:1,method,params}));
 const plan=async(site)=>{const r=await mcp('Bearer test','tools/call',{name,arguments:site?{site}:{}});assert.equal(r.status,200);return JSON.parse(r.body).result.structuredContent;};
 const login=async path=>{
  const r=await request(path+'/login','POST',{Origin:origin});assert.equal(r.status,303);
  const u=new URL(r.headers.location);assert.equal(u.origin,'https://github.com');
  assert.equal(u.searchParams.get('scope'),'read:user');
  assert.equal(u.searchParams.get('code_challenge_method'),'S256');
  assert.equal(u.searchParams.get('redirect_uri'),origin+'/oauth/github/callback');
  assert.match(r.headers['set-cookie'][0],/Secure; HttpOnly; SameSite=Lax/);
  return {u,flow:r.headers['set-cookie'][0].split(';')[0],cb:'/oauth/github/callback?code=mock-code&state='+u.searchParams.get('state')};
 };
 return {probe,request,mcp,plan,login,advance:m=>{clock+=m;},exchanges:()=>exchanges,verifier:()=>lastVerifier};
}
test('one original file requires same-owner browser sign-in and cannot be replayed',async t=>{
 const s=await setup(t);assert.equal((await s.mcp()).status,401);
 const p=await s.plan();assert.equal(p.status,'AUTHENTICATED_SYNTHETIC_SAVE_READY');assert.equal(p.sha256,expected);
 assert.match(p.open_url,/^https:\/\/save\.example\.test\/oauth\/hmp-private-save\/[A-Za-z0-9_-]{43}$/);
 const path=new URL(p.open_url).pathname;
 const starting=await s.request(path+'?utm_source=chatgpt.com');
 assert.match(starting.body.toString(),/Doorgaan met GitHub/);assert.match(starting.headers['cache-control'],/no-store/);assert.equal(starting.headers['referrer-policy'],'same-origin');
 assert.equal((await s.request(path+'/download','POST',{Origin:origin})).status,403);
 assert.equal((await s.request(path+'/login','POST',{Origin:'https://chatgpt.com'})).status,403);
 assert.equal((await s.request(path+'/login','POST',{Origin:'null'})).status,403);
 const login=await s.login(path);
 assert.equal((await s.request(login.cb)).status,403);assert.equal(s.exchanges(),0);
 const verified=await s.request(login.cb,'GET',{Cookie:login.flow});
 assert.equal(verified.status,303);assert.equal(verified.headers.location,path);
 assert.equal(digest(s.verifier()),login.u.searchParams.get('code_challenge'));
 assert.equal((await s.request(login.cb,'GET',{Cookie:login.flow})).status,403);
 assert.equal(s.exchanges(),1);
 const grant=verified.headers['set-cookie'][1].split(';')[0];
 assert.equal((await s.request(path)).status,403);
 const form=await s.request(path,'GET',{Cookie:grant});assert.equal(form.status,200);assert.equal(form.headers['referrer-policy'],'same-origin');
 assert.equal((await s.request(path+'/download','POST',{Origin:'null',Cookie:grant})).status,403);
 assert.equal((await s.request(path+'/download','GET',{Cookie:grant})).status,403);
 assert.equal((await s.request(path+'/download','POST',{Origin:origin})).status,403);
 const downloads=await Promise.all([0,1].map(()=>s.request(path+'/download','POST',{Origin:origin,Cookie:grant})));
 const [ok]=downloads.filter(d=>d.status===200);
 assert.deepEqual(downloads.map(d=>d.status).sort(),[200,403]);
 assert.equal(ok.body.length,72);assert.equal(createHash('sha256').update(ok.body).digest('hex'),expected);
 assert.equal(ok.headers['content-disposition'],'attachment; filename="download-proof.bin"');
 assert.equal(ok.headers['content-type'],'application/octet-stream');
 assert.equal(ok.headers['referrer-policy'],'no-referrer');
});
test('different owner, expired and misbound browser requests fail closed',async t=>{
 const s=await setup(t,{subject:'8901'}), path=new URL((await s.plan()).open_url).pathname;
 const l=await s.login(path);
 const next=new URL((await s.plan()).open_url).pathname, l2=await s.login(next);
 assert.equal((await s.request(l.cb,'GET',{Cookie:l2.flow})).status,403);assert.equal(s.exchanges(),0);
 assert.equal((await s.request(l.cb,'GET',{Cookie:l.flow})).status,403);assert.equal(s.exchanges(),1);
 s.advance(300001);
 assert.equal((await s.request(l2.cb,'GET',{Cookie:l2.flow})).status,403);assert.equal(s.exchanges(),1);
 assert.equal((await s.request(next)).status,403);
 assert.throws(()=>s.probe.issue({subject:'8901',scopes:actor.scopes}),/INSUFFICIENT_SCOPE/);
 assert.throws(()=>s.probe.issue({subject:owner,scopes:new Set()}),/INSUFFICIENT_SCOPE/);
});
test('route disabled and ordinary GitHub callback still goes to existing issuer',async t=>{
 const s=await setup(t,{enabled:false});
 const r=await s.mcp('Bearer test','tools/list',{});assert.deepEqual(JSON.parse(r.body).result.tools,[]);
 assert.equal((await s.request(SAVE_PREFIX+'a'.repeat(43))).status,404);
 assert.equal((await s.request('/oauth/github/callback?state=hmpdl_'+ 'a'.repeat(43))).headers['x-oauth-fallback'],undefined);
 assert.equal((await s.request('/oauth/github/callback?state='+ 'a'.repeat(43))).headers['x-oauth-fallback'],'yes');
});
test('GitHub resolver uses exact endpoints, verifier and matching numeric account',async ()=>{
 const calls=[];
 const resolve=createDownloadGithubSubjectResolver({clientId:'local-id',clientSecret:'local-secret',
  githubCallback:origin+'/oauth/github/callback',allowedGithubIds:new Set([owner])},async (url,opts)=>{
  calls.push({url,opts});
  return {ok:true,json:async()=>url.endsWith('/user')?{id:Number(owner)}:{access_token:'test-token'}};
 });
 assert.equal(await resolve('mock-code','mock-verifier'),owner);
 assert.deepEqual(calls.map(x=>x.url),['https://github.com/login/oauth/access_token','https://api.github.com/user']);
 assert.ok(calls.every(x=>x.opts.redirect==='error'));
 assert.equal(JSON.parse(calls[0].opts.body).code_verifier,'mock-verifier');
 assert.equal(JSON.parse(calls[0].opts.body).redirect_uri,origin+'/oauth/github/callback');
 assert.equal(calls[1].opts.headers.Authorization,'Bearer test-token');
});


const cssReceipt=(content,path=STAGING_SAVE_FILE)=>({content,path,size_bytes:Buffer.byteLength(content),sha256:createHash('sha256').update(content).digest('hex')});
test('fixed staging CSS is read no sooner than scoped MCP and returned byte-for-byte only after same-owner browser login',async t=>{
 const source='\uFEFF/* één */\r\nbody {color: black}\r\n';
 let reads=0;
 const s=await setup(t,{readStagingCss:async()=>{reads++;return cssReceipt(source);}});
 assert.equal((await s.mcp()).status,401);
 await assert.rejects(s.probe.issue({subject:'8901',scopes:actor.scopes}),/INSUFFICIENT_SCOPE/);
 assert.equal(reads,0);
 const p=await s.plan(), path=new URL(p.open_url).pathname;
 assert.deepEqual(Object.keys(p).sort(),['filename','open_url','sha256','size_bytes','status','website_changed']);
 assert.equal(p.status,'AUTHENTICATED_CONCEPT4_CSS_SAVE_READY');
 assert.equal(p.sha256,cssReceipt(source).sha256);
 assert.equal(p.filename,'style.css');
 assert.equal((await s.request(path+'/download','POST',{Origin:origin})).status,403);
 assert.equal(reads,1);
 const login=await s.login(path);
 const verified=await s.request(login.cb,'GET',{Cookie:login.flow});
 const grant=verified.headers['set-cookie'][1].split(';')[0];
 const downloads=await Promise.all([0,1].map(()=>s.request(path+'/download','POST',{Origin:origin,Cookie:grant})));
 assert.deepEqual(downloads.map(d=>d.status).sort(),[200,403]);
 const result=downloads.find(d=>d.status===200);
 assert.deepEqual(result.body,Buffer.from(source));
 assert.equal(result.headers['content-disposition'],'attachment; filename="style.css"');
 assert.equal(reads,2);
});
test('staging save rejects wrong paths, mismatched receipts and changes after issue',async t=>{
 for(const receipt of [cssReceipt('body{}','wp-config.php'),{...cssReceipt('body{}'),sha256:'incorrect'},cssReceipt('x'.repeat(16385))]){
  const s=await setup(t,{readStagingCss:async()=>receipt});
  await assert.rejects(s.probe.issue(actor),/STAGING_SAVE_FILE_UNVERIFIED/);
 }
 let reads=0;
 const s=await setup(t,{readStagingCss:async()=>cssReceipt(++reads===1?'a{}':'b{}')});
 const path=new URL((await s.plan()).open_url).pathname,l=await s.login(path);
 const v=await s.request(l.cb,'GET',{Cookie:l.flow}),grant=v.headers['set-cookie'][1].split(';')[0];
 const failed=await s.request(path+'/download','POST',{Origin:origin,Cookie:grant});
 assert.equal(failed.status,409);
 assert.equal(failed.headers['content-disposition'],undefined);
 assert.equal((await s.request(path+'/download','POST',{Origin:origin,Cookie:grant})).status,403);
});


test('staging package intents bind two separate sites and do not disclose file bytes in the tool result',async t=>{
 const a='test.first.example', b='test.second.example', reads=[];
 const s=await setup(t,{packageDownload:{targets:new Map([[a,{}],[b,{}]]),read:async site=>{
  reads.push(site);return cssReceipt(site===a?'first example license':'second example license',PACKAGE_SAVE_FILE);
 }}});
 await assert.rejects(s.probe.issue(actor,'first.example'),/PACKAGE_SAVE_SITE_NOT_ALLOWED/);
 await assert.rejects(s.probe.issue({subject:owner,scopes:new Set()},a),/INSUFFICIENT_SCOPE/);
 const r=await s.mcp('Bearer test','tools/call',{name:PACKAGE_SAVE_NAME,arguments:{site:a,path:'wp-config.php'}});
 assert.equal(JSON.parse(r.body).result.isError,true);
 assert.deepEqual(reads,[]);
 const first=await s.plan(a), second=await s.plan(b);
 assert.equal(first.status,'AUTHENTICATED_STAGING_PACKAGE_SAVE_READY');
 assert.equal(second.site,b);assert.equal(second.filename,PACKAGE_SAVE_FILE);
 assert.equal(Object.hasOwn(second,'content'),false);
 const start=async plan=>{
  const p=new URL(plan.open_url).pathname,l=await s.login(p);
  const v=await s.request(l.cb,'GET',{Cookie:l.flow});assert.equal(v.status,303);
  return {p,grant:v.headers['set-cookie'][1].split(';')[0]};
 };
 const x=await start(first), y=await start(second);
 assert.equal((await s.request(x.p+'/download','POST',{Origin:origin,Cookie:y.grant})).status,403);
 const saved=await s.request(y.p+'/download','POST',{Origin:origin,Cookie:y.grant});
 assert.equal(saved.status,200);assert.equal(saved.body.toString(),'second example license');
 assert.equal(saved.headers['content-disposition'],'attachment; filename="license.txt"');
 assert.deepEqual(reads,[a,b,b]);
});


test('configured core fixture rejects otherwise self-consistent but unpinned bytes and private paths',async t=>{
 const a='test.first.example';
 let fixture=cssReceipt('a'.repeat(6061),'wp-includes/css/buttons.min.css');
 const s=await setup(t,{packageDownload:{targets:new Map([[a,{}]]),coreButtons:true,read:async()=>fixture}});
 await assert.rejects(s.probe.issue(actor,a),/PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED/);
 fixture=cssReceipt('a'.repeat(6061),'wp-config.php');
 await assert.rejects(s.probe.issue(actor,a),/STAGING_SAVE_FILE_UNVERIFIED/);
 await assert.rejects(s.probe.issue(actor,'another.example'),/PACKAGE_SAVE_SITE_NOT_ALLOWED/);
});


test('owner can select two different pinned files, without exposing bytes or changing path at download',async t=>{
 const site='test.example.com', a='wp-includes/css/buttons.min.css', b='wp-admin/css/l10n.min.css';
 const reads=[], contents=new Map([[a,'/* buttons */'],[b,'/* l10n */']]);
 const pins=new Map([...contents].map(([path,body])=>[path,{size:Buffer.byteLength(body),sha256:digest(body)}]));
 for(const [path,body] of contents)pins.get(path).sha256=createHash('sha256').update(body).digest('hex');
 const s=await setup(t,{packageDownload:{targets:new Map([[site,{}]]),approvedCss:new Map([[site,{type:'other',files:pins}]]),
  read:async(k,path)=>{reads.push([k,path]);return cssReceipt(contents.get(path),path);}}});
 for(const path of [undefined,'wp-config.php','wp-includes/css/../buttons.min.css',a+'\n']){
  await assert.rejects(s.probe.issue(actor,site,path),/PACKAGE_SAVE_FILE_NOT_ALLOWED/);
 }
 await assert.rejects(s.probe.issue(actor,'other.example.com',a),/PACKAGE_SAVE_SITE_NOT_ALLOWED/);
 await assert.rejects(s.probe.issue({subject:'789',scopes:actor.scopes},site,a),/INSUFFICIENT_SCOPE/);
 assert.equal(reads.length,0);
 const receipts=[];
 for(const path of [a,b]){
  const r=await s.mcp('Bearer test','tools/call',{name:PACKAGE_SAVE_NAME,arguments:{site,path}});
  const j=JSON.parse(r.body).result.structuredContent;
  assert.equal(j.path,path);assert.equal(j.filename,path.split('/').at(-1));
  assert.equal(Object.hasOwn(j,'content'),false);
  const url=new URL(j.open_url).pathname, l=await s.login(url), v=await s.request(l.cb,'GET',{Cookie:l.flow});
  assert.equal(v.status,303);
  const hdr={Origin:origin,Cookie:v.headers['set-cookie'][1].split(';')[0]};
  assert.equal((await s.request(url+'/download?path='+encodeURIComponent(path===a?b:a),'POST',hdr)).status,404);
  receipts.push([path,url,hdr]);
 }
 // One browser grant for the second request cannot retrieve the first file.
 assert.equal((await s.request(receipts[0][1]+'/download','POST',receipts[1][2])).status,403);
 for(const [path,url,hdr] of receipts){
  const result=await s.request(url+'/download','POST',hdr);
  assert.equal(result.status,200);assert.equal(result.body.toString(),contents.get(path));
  assert.equal(result.headers['content-disposition'],'attachment; filename="'+path.split('/').at(-1)+'"');
  assert.equal((await s.request(url+'/download','POST',hdr)).status,403);
 }
 assert.deepEqual(reads,[[site,a],[site,b],[site,a],[site,b]]);
});


test('approved path, digest and grant cannot cross staging sites',async t=>{
 const a='test.first.example', b='test.second.example', same='wp-includes/css/buttons.min.css', aOnly='wp-admin/css/l10n.min.css';
 const text=new Map([[a,'first CSS'],[b,'second CSS']]);
 const pin=site=>({size:Buffer.byteLength(text.get(site)),sha256:createHash('sha256').update(text.get(site)).digest('hex')});
 const css=new Map([[a,{files:new Map([[same,pin(a)],[aOnly,pin(a)]])}],[b,{files:new Map([[same,pin(b)]])}]]);
 const reads=[];
 const s=await setup(t,{packageDownload:{targets:new Map([[a,{}],[b,{}]]),approvedCss:css,read:async (site,path)=>{
  reads.push([site,path]); return cssReceipt(text.get(site),path);
 }}});
 await assert.rejects(s.probe.issue(actor,b,aOnly),/PACKAGE_SAVE_FILE_NOT_ALLOWED/);
 assert.deepEqual(reads,[]);
 const one=await s.probe.issue(actor,a,same), two=await s.probe.issue(actor,b,same);
 assert.notEqual(one.sha256,two.sha256);
 assert.equal(one.site,a); assert.equal(two.site,b);
 const u=new URL(one.open_url).pathname,v=new URL(two.open_url).pathname;
 const flow=await s.login(u), signed=await s.request(flow.cb,'GET',{Cookie:flow.flow});
 const headers={Origin:origin,Cookie:signed.headers['set-cookie'][1].split(';')[0]};
 assert.equal((await s.request(v+'/download','POST',headers)).status,403);
 assert.equal((await s.request(u+'/download','POST',headers)).body.toString(),text.get(a));
 assert.deepEqual(reads,[[a,same],[b,same],[a,same]]);
});


test('one bounded signed-in browser session does not authorize a file without its own grant',async t=>{
 const a='test.first.example',path='wp-includes/css/buttons.min.css',receipt=cssReceipt('fixture',path);
 const scope={targets:new Map([[a,{}]]),approvedCss:new Map([[a,{files:new Map([[path,{size:receipt.size_bytes,sha256:receipt.sha256}]])}]]),
  read:async()=>receipt};
 const s=await setup(t,{reuseBrowserSession:true,packageDownload:scope});
 const create=async()=>new URL((await s.probe.issue(actor,a,path)).open_url).pathname;
 const first=await create();
 const l=await s.login(first), v=await s.request(l.cb,'GET',{Cookie:l.flow});
 assert.equal(v.status,303);
 const cookies=v.headers['set-cookie'], auth=cookies.find(x=>x.startsWith('__Host-hmp-dl-session='));
 assert.match(auth,/Max-Age=300; Secure; HttpOnly; SameSite=Strict$/);
 const session=auth.split(';')[0], header={Origin:origin,Cookie:session};
 const uses=async (u)=>s.request(u+'/login','POST',header);
 const next=await create();
 assert.equal((await s.request(next+'/download','POST',header)).status,403);
 assert.equal((await s.request(next+'/login','POST',{...header,Origin:'https://third-party.test'})).status,403);
 assert.match((await s.request(next,'GET',{Cookie:session})).body.toString(),/Doorgaan met bestaande sessie/);
 const reused=await uses(next);
 assert.equal(reused.status,303);assert.equal(reused.headers.location,next);
 const g=reused.headers['set-cookie'][0].split(';')[0];
 assert.equal((await s.request(first+'/download','POST',{Origin:origin,Cookie:g})).status,403);
 assert.equal((await s.request(next+'/download','POST',{Origin:origin,Cookie:g})).body.toString(),'fixture');
 assert.equal((await s.request(next+'/download','POST',{Origin:origin,Cookie:g})).status,403);
 for(let i=0;i<5;i++){let u=await create();assert.equal((await uses(u)).headers.location,u);}
 assert.match((await uses(await create())).headers.location,/^https:\/\/github\.com\//);
 assert.equal(s.exchanges(),1);
});
test('session is opt-in, forged/expired cookies cannot skip GitHub and an expired reused grant cannot download',async t=>{
 const a='test.first.example',path='wp-includes/css/buttons.min.css',receipt=cssReceipt('fixture',path);
 const scope={targets:new Map([[a,{}]]),approvedCss:new Map([[a,{files:new Map([[path,{size:receipt.size_bytes,sha256:receipt.sha256}]])}]]),read:async()=>receipt};
 const x=await setup(t,{packageDownload:scope});
 const px=new URL((await x.probe.issue(actor,a,path)).open_url).pathname;
 const lx=await x.login(px), vx=await x.request(lx.cb,'GET',{Cookie:lx.flow});
 assert.equal(vx.headers['set-cookie'].some(c=>c.startsWith('__Host-hmp-dl-session=')),false);
 const s=await setup(t,{packageDownload:scope,reuseBrowserSession:true});
 const create=async()=>new URL((await s.probe.issue(actor,a,path)).open_url).pathname;
 const u=await create(), l=await s.login(u), v=await s.request(l.cb,'GET',{Cookie:l.flow});
 const h={Origin:origin,Cookie:v.headers['set-cookie'].find(c=>c.startsWith('__Host-hmp-dl-session=')).split(';')[0]};
 assert.match((await s.request((await create())+'/login','POST',{...h,Cookie:'__Host-hmp-dl-session='+'x'.repeat(43)})).headers.location,/^https:\/\/github\.com\//);
 s.advance(299_000);
 const next=await create(), reused=await s.request(next+'/login','POST',h);
 assert.equal(reused.headers.location,next);
 const g=reused.headers['set-cookie'][0].split(';')[0];
 s.advance(1_001);
 assert.equal((await s.request(next+'/download','POST',{Origin:origin,Cookie:g})).status,403);
 assert.match((await s.request((await create())+'/login','POST',h)).headers.location,/^https:\/\/github\.com\//);
});

test('private ZIP stream requires the same owner and grants only one download',async t=>{
 const bytes=Buffer.from('504b0506000000000000000000000000000000000000','hex');
 const sha256=createHash('sha256').update(bytes).digest('hex');
 const receipt='A'.repeat(43),metadata={subject:owner,sha256,size_bytes:bytes.length,expires_at:60000};
 let opens=0;
 const s=await setup(t,{verifiedArchive:{
  describe:async (id,subject)=>{assert.equal(id,receipt);assert.equal(subject,owner);return metadata;},
  open:async(id,subject)=>{assert.equal(id,receipt);assert.equal(subject,owner);opens++;return {...metadata,stream:Readable.from([bytes])};}
 }});
 await assert.rejects(s.probe.issueArchive({subject:'9999',scopes:actor.scopes},receipt),/INSUFFICIENT_SCOPE/);
 const p=await s.probe.issueArchive(actor,receipt);
 assert.equal(p.status,'PRIVATE_ARCHIVE_SAVE_READY');
 assert.equal(p.sha256,sha256);
 assert.ok(!JSON.stringify(p).includes(receipt));
 const path=new URL(p.open_url).pathname;
 assert.equal((await s.request(path+'/download','POST',{Origin:origin})).status,403);assert.equal(opens,0);
 const l=await s.login(path), verified=await s.request(l.cb,'GET',{Cookie:l.flow});
 const grant=verified.headers['set-cookie'][1].split(';')[0];
 const responses=await Promise.all([1,2].map(()=>s.request(path+'/download','POST',{Origin:origin,Cookie:grant})));
 assert.deepEqual(responses.map(r=>r.status).sort(),[200,403]);
 const ok=responses.find(r=>r.status===200);
 assert.equal(ok.headers['content-type'],'application/zip');
 assert.match(ok.headers['cache-control'],/no-store/);
 assert.equal(ok.headers['content-disposition'],'attachment; filename="theme-verification.zip"');
 assert.deepEqual(ok.body,bytes);assert.equal(opens,1);
});
test('archive expiry and mismatch are denied without serving bytes',async t=>{
 const id='B'.repeat(43);
 const d={subject:owner,sha256:'a'.repeat(64),size_bytes:22,expires_at:30_000};
 const s=await setup(t,{verifiedArchive:{
  describe:async()=>d,
  open:async()=>({...d,sha256:'b'.repeat(64),stream:Readable.from([Buffer.alloc(22)])})
 }});
 const p=await s.probe.issueArchive(actor,id),path=new URL(p.open_url).pathname;
 const l=await s.login(path),verified=await s.request(l.cb,'GET',{Cookie:l.flow});
 const grant=verified.headers['set-cookie'][1].split(';')[0];
 const r=await s.request(path+'/download','POST',{Origin:origin,Cookie:grant});
 assert.equal(r.status,409);assert.doesNotMatch(r.headers['content-type'],/zip/);
 s.advance(30_001);
 await assert.rejects(s.probe.issueArchive(actor,id),/ARCHIVE_RECEIPT_INVALID/);
});

test('interrupted archive can restart once after new login without changing the bytes',async t=>{
 const bytes=Buffer.from('504b0506000000000000000000000000000000000000','hex');
 const meta={subject:owner,sha256:createHash('sha256').update(bytes).digest('hex'),size_bytes:bytes.length,expires_at:50_000};
 const receipt='Q'.repeat(43);let reads=0;
 const s=await setup(t,{verifiedArchive:{
  describe:async id=>{assert.equal(id,receipt);return meta;},
  open:async id=>{assert.equal(id,receipt);return {...meta,stream:++reads===1?
   Readable.from((async function*(){yield bytes.subarray(0,8);await new Promise(r=>setImmediate(r));throw Error('test interruption');})()):
   Readable.from([bytes])};}
 }});
 const path=new URL((await s.probe.issueArchive(actor,receipt)).open_url).pathname;
 const loginHeaders=async()=>{const l=await s.login(path),v=await s.request(l.cb,'GET',{Cookie:l.flow});return {Origin:origin,Cookie:v.headers['set-cookie'][1].split(';')[0]};};
 const old=await loginHeaders();
 await assert.rejects(s.request(path+'/download','POST',old));
 assert.equal((await s.request(path+'/download','POST',old)).status,403);
 assert.match((await s.request(path)).body.toString(),/Doorgaan met GitHub/);
 const fresh=await loginHeaders();
 assert.notEqual(fresh.Cookie,old.Cookie);
 assert.equal((await s.request(path+'/download','POST',old)).status,403);
 const result=await s.request(path+'/download','POST',fresh);
 assert.deepEqual(result.body,bytes);assert.equal(reads,2);
 assert.equal((await s.request(path)).status,403);
});

test('archive restart has one retry, and keeps the original expiry',async t=>{
 const meta={subject:owner,sha256:'c'.repeat(64),size_bytes:22,expires_at:50_000};
 const receipt='R'.repeat(43);let reads=0;
 const settings={verifiedArchive:{
  describe:async()=>meta,
  open:async()=>{reads++;return {...meta,stream:Readable.from((async function*(){yield Buffer.alloc(8);await new Promise(r=>setImmediate(r));throw Error('test interruption');})())};}
 }};
 const auth=async(s,path)=>{const l=await s.login(path),v=await s.request(l.cb,'GET',{Cookie:l.flow});return {Origin:origin,Cookie:v.headers['set-cookie'][1].split(';')[0]};};
 const s=await setup(t,settings), path=new URL((await s.probe.issueArchive(actor,receipt)).open_url).pathname;
 for(let i=0;i<2;i++)await assert.rejects(s.request(path+'/download','POST',await auth(s,path)));
 assert.equal((await s.request(path)).status,403);assert.equal(reads,2);
 const x=await setup(t,settings), px=new URL((await x.probe.issueArchive(actor,receipt)).open_url).pathname;
 x.advance(49_000);
 await assert.rejects(x.request(px+'/download','POST',await auth(x,px)));
 x.advance(1_001);
 assert.equal((await x.request(px)).status,403);
 assert.equal(reads,3);
});
