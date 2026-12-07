import test from 'node:test';
import http from 'node:http';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import ssh2 from 'ssh2';
import { configure, createServer } from '../src/server.mjs';
import { PROBE_ORIGIN } from '../src/binary-download-probe.mjs';
const origin='https://qa.example.com', parent='example.com', site='test.'+parent,
 read='read_staging_theme_css_segment',root='/home/u1/domains/example.com/public_html/test',
 path='wp-content/themes/theme/style.css', key=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
const pin={site,parent,root,account:'u1',order:1,ip:'1.1.1.1',
 fingerprint:'SHA256:'+createHash('sha256').update('fixture').digest('base64').slice(0,-1),key_slot:1,files:['probe.txt']};
const env={
 HMP_PUBLIC_URL:origin,HMP_QA_EXPECTED_ORIGIN:origin,HMP_QA_CSS_READ:'true',HMP_AUTH_MODE:'hostinger-oauth',
 HMP_ALLOWED_GITHUB_IDS:'[123]',HMP_ALLOWED_ORDERS:'[1]',HMP_SFTP_TEST_BINDINGS:JSON.stringify([pin]),
 HMP_SFTP_KEY_1_BASE64:Buffer.from(ssh2.utils.generateKeyPairSync('ed25519').private).toString('base64'),
 HMP_OAUTH_GITHUB_CLIENT_ID:'fixture',HMP_OAUTH_GITHUB_CLIENT_SECRET:'fixture',HMP_OAUTH_COOKIE_KEY:'x'.repeat(40),
 HMP_OAUTH_SIGNING_PRIVATE_JWK:JSON.stringify(key.export({format:'jwk'})),HMP_HOSTINGER_API_TOKEN:'fixture-provider-token',
 HMP_EXACT_STAGING_STYLE_TEST_SITE:site,HMP_EXACT_STAGING_STYLE_TEST_THEME:'theme',HMP_QA_CSS_STATE_DIR:'/tmp/exact-private-fixture'
};
test('QA profile fails closed on production, wrong host, ambiguous bindings, wrong type, or missing intent/storage',()=>{
 for(const override of [
  {HMP_PUBLIC_URL:PROBE_ORIGIN,HMP_QA_EXPECTED_ORIGIN:PROBE_ORIGIN},
  {HMP_PUBLIC_URL:'https://other.example.com'},{HMP_QA_CSS_READ:'false'},{HMP_ALLOWED_GITHUB_IDS:'[123,124]'},
  {HMP_ALLOWED_ORDERS:'[1,2]'},{HMP_QA_CSS_STATE_DIR:undefined},{HMP_AUTH_MODE:'standalone'},
  {HMP_EXACT_STAGING_STYLE_TEST_SITE:parent},
  {HMP_SFTP_TEST_BINDINGS:JSON.stringify([{...pin,root:root+'/nested'}])}
 ]) assert.throws(()=>configure({...env,...override}));
});
test('QA profile only publishes a pinned read action and refuses writes and mismatched paths before any provider call',async()=>{
 const cfg=configure(env);
 assert.deepEqual(cfg.toolCatalog.map(t=>t.name),[read]);
 const actor={subject:'123',scopes:new Set(['hosting:read','hosting:stage'])};
 assert.throws(()=>cfg.invoke('apply_staging_theme_css_probe',{},actor),/QA_CSS_TOOL_OR_OWNER_DENIED/);
 assert.throws(()=>cfg.invoke(read,{}, {...actor,subject:'124'}),/QA_CSS_TOOL_OR_OWNER_DENIED/);
 assert.throws(()=>cfg.invoke(read,{}, {...actor,scopes:new Set(['hosting:stage'])}),/INSUFFICIENT_SCOPE/);
 await assert.rejects(cfg.invoke(read,{site:parent,path,offset:0},actor),/EXACT_THEME_CSS_SCOPE/);
 await assert.rejects(cfg.invoke(read,{site,path:'wp-content/themes/other/style.css',offset:0},actor),/EXACT_THEME_CSS_SCOPE/);
});
test('QA HTTP rejects no token, wrong owner and production audience; authenticated catalog is read-only',async t=>{
 const server=createServer(configure(env)).listen(0,'127.0.0.1'); await once(server,'listening');
 t.after(()=>new Promise(r=>server.close(r)));
 function token(sub='123',aud=origin+'/mcp'){
  const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
  const raw=enc({alg:'RS256',kid:'hmp-2026-01',typ:'at+jwt'})+'.'+enc({iss:origin,aud,sub,scope:'hosting:read hosting:stage',exp:Math.floor(Date.now()/1000)+120});
  return 'Bearer '+raw+'.'+sign('sha256',Buffer.from(raw),key).toString('base64url');
 }
 async function rpc(authorization,request={method:'tools/list',params:{}}){
  return new Promise((resolve,reject)=>{
   const req=http.request({host:'127.0.0.1',port:server.address().port,path:'/mcp',method:'POST',headers:{host:'qa.example.com',
    accept:'application/json, text/event-stream','content-type':'application/json',...(authorization?{authorization}:{})}},res=>{
    const body=[];res.on('data',x=>body.push(x));res.on('end',()=>resolve({status:res.statusCode,json:async()=>JSON.parse(Buffer.concat(body))}));
   });req.on('error',reject);req.end(JSON.stringify({jsonrpc:'2.0',id:1,...request}));
  });
 }
 for(const v of [undefined,token('124'),token('123',PROBE_ORIGIN+'/mcp')])assert.equal((await rpc(v)).status,401);
 const accepted=await rpc(token());assert.equal(accepted.status,200);assert.deepEqual((await accepted.json()).result.tools.map(t=>t.name),[read]);
 const denied=await rpc(token(),{method:'tools/call',params:{name:'apply_staging_theme_css_probe',arguments:{}}});
 assert.equal((await denied.json()).result.isError,true);
});
