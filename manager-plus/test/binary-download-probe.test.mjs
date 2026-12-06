import {registerAppTool} from '@modelcontextprotocol/ext-apps/server';
import {ReadResourceResultSchema,ListResourcesResultSchema,TextResourceContentsSchema,ResourceLinkSchema,EmbeddedResourceSchema} from '@modelcontextprotocol/core';
import {request} from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mountProbe} from '../widget/binary-probe-view.mjs';
import {createServer,handler,staticCardTool,TOOLS} from '../src/server.mjs';
import {createBinaryDownloadProbe,createStaticCardProbe,STATIC_PROBE_URI,PROBE_NAME,PROBE_URI,PROBE_URI_LEGACY,widgetMeta,LINK_PROBE_NAME,LINK_PROBE_PATH,LINK_PROBE_RAW_PATH,createSyntheticLinkProbe,PRIVATE_PROBE_NAME,PRIVATE_PROBE_URI,createPrivateSyntheticProbe} from '../src/binary-download-probe.mjs';
import {BINARY_QA_SHA256} from '../src/sftp-stage-storage.mjs';
import {sha} from '../src/security.mjs';

async function fixture(t,{probe=true,staticOnly=false,linkOnly=false,privateOnly=false}={}){
 let now=Date.now();
 const local='http://127.0.0.1';
 let port, url;const diagnostics=[];
 const tickets=createBinaryDownloadProbe({origin:'https://hmp.example.test',now:()=>now});
 const active=probe?(staticOnly?createStaticCardProbe():tickets):undefined;
 const syntheticLinkProbe=linkOnly?createSyntheticLinkProbe({origin:'https://hmp.example.test'}):undefined;
 const privateSyntheticProbe=privateOnly?createPrivateSyntheticProbe('owner'):undefined;
 const server=createServer({publicUrl:local,issuer:local,syntheticLinkProbe,
  authenticate:async bearer=>{
   if(bearer==='Bearer fixture-other')return {subject:'other',scopes:new Set(['hosting:read'])};
   if(bearer==='Bearer fixture-no-read')return {subject:'owner',scopes:new Set(['hosting:stage'])};
   if(bearer!=='Bearer fixture-owner')throw Error('unauthorized');
   return {subject:'owner',scopes:new Set(['hosting:read'])};
  },
  invoke:handler({policies:new Map(),binaryDownloadProbe:active,syntheticLinkProbe,privateSyntheticProbe}),
  ...(privateOnly?{toolCatalog:TOOLS.filter(t=>t.name===PRIVATE_PROBE_NAME)}:{}),
  ...(linkOnly?{toolCatalog:TOOLS.filter(t=>t.name===LINK_PROBE_NAME)}:{}),
  ...(probe?{binaryDownloadProbe:active,toolCatalog:staticOnly?TOOLS.map(x=>x.name===PROBE_NAME?staticCardTool(x):x):TOOLS}:{}),acceptedHosts:['127.0.0.1'],modernProtocol:true,diagnostic:x=>diagnostics.push(x)
 });
 await new Promise((res,rej)=>{server.listen(0,'127.0.0.1',res);server.once('error',rej)});
 t.after(()=>new Promise(r=>server.close(r)));
 port=server.address().port;url=local+':'+port;
 const send=(path,{method,headers,body})=>new Promise((resolve,reject)=>{
  const q=request({hostname:'127.0.0.1',port,method,path,headers},r=>{
   const chunks=[];r.on('data',x=>chunks.push(x));r.on('error',reject);
   r.on('end',()=>{const b=Buffer.concat(chunks);resolve({status:r.statusCode,headers:{get:name=>r.headers[name]},json:async()=>JSON.parse(b),arrayBuffer:async()=>b});});
  });q.on('error',reject);q.end(body);
 });
 const call=(method,params,authenticated=true,modernMode=false)=>send('/mcp',{method:'POST',headers:{
  host:'127.0.0.1',
  'content-type':'application/json',accept:'application/json, text/event-stream',
  ...(authenticated?{authorization:'Bearer '+(typeof authenticated==='string'?authenticated:'fixture-owner')}:{}),
  ...(modernMode?{'mcp-protocol-version':'2026-07-28','mcp-method':method}:{})
 },body:JSON.stringify({jsonrpc:'2.0',id:1,method,params:modernMode?{...params,_meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{}}}:params})});
 const modern=()=>send('/mcp',{method:'POST',headers:{
    host:'127.0.0.1','content-type':'application/json',accept:'application/json, text/event-stream',
    authorization:'Bearer fixture-owner','mcp-protocol-version':'2026-07-28','mcp-method':'tools/call','mcp-name':PROBE_NAME
 },body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/call',params:{
  name:PROBE_NAME,arguments:{source:'self_test'},_meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{}}
 }})});
 const http=(href,method='GET')=>send(new URL(href).pathname+new URL(href).search,{method,headers:{host:'127.0.0.1'}});
 const make=()=>call('tools/call',{name:PROBE_NAME,arguments:{source:'self_test'}}).then(r=>r.json());
 return {call,http,make,modern,diagnostics,advance:n=>{now+=n}};
}
test('authenticated MCP fixture downloads exact bytes once; token lives only in widget metadata',async t=>{
 const f=await fixture(t);
 assert.equal((await f.call('tools/call',{name:PROBE_NAME,arguments:{source:'self_test'}},false)).status,401);
 const {result:{structuredContent,content,_meta}}=await f.make();
 assert.equal(structuredContent.sha256,BINARY_QA_SHA256);
 assert.equal(structuredContent.website_changed,false);
 const href=_meta.binaryProbe.href;
 assert.ok(href.startsWith('https://hmp.example.test/_hmp/download-probe/'));
 const secret=href.split('/').at(-1);
 assert.ok(!JSON.stringify([structuredContent,content]).includes(secret));
 assert.equal((await f.http(href,'HEAD')).status,404);
 const result=await f.http(href);
 assert.equal(result.status,200);
 assert.equal(result.headers.get('cache-control'),'private, no-store');
 assert.equal(result.headers.get('content-disposition'),'attachment; filename="hmp-proef.png"');
 const contents=Buffer.from(await result.arrayBuffer());
 assert.equal(contents.length,72);assert.equal(sha(contents),BINARY_QA_SHA256);
 assert.equal((await f.http(href)).status,404);
});
test('expired tickets, disabled endpoint, unknown resource and unconfigured staging fail closed',async t=>{
 const f=await fixture(t);
 const {result:{_meta}}=await f.make();f.advance(120_000);
 assert.equal((await f.http(_meta.binaryProbe.href)).status,404);
 assert.equal((await f.call('resources/read',{uri:PROBE_URI},false)).status,401);
 assert.equal((await (await f.call('resources/read',{uri:'ui://unknown/no.html'})).json()).error.code,-32602);
 const z=await (await f.call('tools/call',{name:PROBE_NAME,arguments:{source:'staging_fixture'}})).json();
 assert.equal(z.result.structuredContent.reason,'BINARY_PROBE_BYTES_UNVERIFIED');
 const off=await fixture(t,{probe:false});
 const catalog=await (await off.call('tools/list')).json();
 assert.equal(catalog.result.tools.some(x=>x.name===PROBE_NAME),false);
 assert.equal((await off.http(_meta.binaryProbe.href)).status,404);
});
test('standard app bridge subscribes before connecting and opens the ticket only on click',async t=>{
 const f=await fixture(t);
 const {result:{_meta}}=await f.make();
 const v=await (await f.call('resources/read',{uri:PROBE_URI})).json();
 const html=v.result.contents[0].text;
 assert.match(html, /<script type="module">/);
 assert.match(html, /ui\/initialize/);
 assert.ok(!html.includes(_meta.binaryProbe.href));
 const forwarded=[], events={};let click;
 const button={disabled:true,addEventListener:(_name,fn)=>{click=fn}},status={textContent:''};
 const app={
  async connect(){assert.equal(typeof this.ontoolresult,'function');},
  async openLink(arg){forwarded.push(arg);}
 };
 const window={addEventListener:(n,fn)=>{events[n]=fn;}};
 await mountProbe({app,document:{getElementById:n=>n==='download'?button:status},window,origin:'https://hmp.example.test'});
 assert.equal(button.disabled,true);
 app.ontoolresult({_meta});
 assert.equal(button.disabled,false);
 assert.equal(forwarded.length,0);
 await click();
 assert.equal(forwarded[0].url,_meta.binaryProbe.href);
 assert.equal(button.disabled,true);
 app.ontoolresult({_meta:{binaryProbe:{href:'https://wrong.example.test/'+_meta.binaryProbe.href.split('/').at(-1),expires_at:Date.now()+60000}}});
 assert.equal(button.disabled,true);
 assert.equal(forwarded.length,1);
 app.ontoolresult({_meta});
 app.ontoolcancelled();
 assert.equal(button.disabled,true);
 assert.equal(forwarded.length,1);
});

test('legacy ChatGPT host metadata path remains optional and validated',async t=>{
 const f=await fixture(t),{result:{_meta}}=await f.make();
 let click;const seen=[];
 const button={disabled:true,addEventListener:(_name,fn)=>{click=fn}},status={textContent:''};
 const app={async connect(){throw new Error('legacy host');}};
 const window={addEventListener:()=>{},openai:{toolResponseMetadata:{mcp_tool_result:{_meta}},openExternal:arg=>seen.push(arg)}};
 await mountProbe({app,document:{getElementById:n=>n==='download'?button:status},window,origin:'https://hmp.example.test'});
 assert.equal(button.disabled,false);
 await click();
 assert.equal(seen[0].href,_meta.binaryProbe.href);
 assert.equal(seen[0].redirectUrl,false);
 assert.equal(button.disabled,true);
});

test('modern MCP reply keeps widget-only URL separate and preserves protocol metadata',async t=>{
 const f=await fixture(t);
 const {result}=await (await f.modern()).json();
 assert.equal(result.resultType,'complete');
 assert.equal(result._meta['io.modelcontextprotocol/serverInfo'].name,'hostinger-manager-plus');
 assert.match(result._meta.binaryProbe.href,/^https:\/\/hmp\.example\.test\//);
 assert.ok(!JSON.stringify([result.content,result.structuredContent]).includes(result._meta.binaryProbe.href));
});

test('both exact card URIs return an SDK-valid card, current is the only advertised URI',async t=>{
 const f=await fixture(t);
 for(const modernMode of [false,true]){
  const listed=await (await f.call('resources/list',{},true,modernMode)).json();
  const catalog=ListResourcesResultSchema.parse(listed.result);
  assert.deepEqual(catalog.resources.map(r=>r.uri),[PROBE_URI]);
  const results=[];
  for(const uri of [PROBE_URI,PROBE_URI_LEGACY]){
   const read=await f.call('resources/read',{uri},true,modernMode);
   const value=await read.json();
   assert.equal(read.status,200);
   assert.equal(value.error,undefined);
   if(modernMode)assert.equal(value.result.resultType,'complete');
   const {contents}=ReadResourceResultSchema.parse(value.result);
   assert.equal(contents.length,1);
   const card=TextResourceContentsSchema.parse(contents[0]);
   assert.equal(card.uri,uri);
   assert.equal(card.mimeType,'text/html;profile=mcp-app');
   assert.match(card.text,/<button id="download"/);
   results.push(card.text);
  }
  assert.equal(...results);
 }
 const unknown='ui://hosting-manager-plus/another-private-card.html';
 const r=await f.call('resources/read',{uri:unknown});
 assert.equal(r.status,200);
 assert.equal((await r.json()).error.code,-32602);
 assert.equal((await f.call('resources/read',{uri:PROBE_URI_LEGACY},false,true)).status,401);
 assert.ok(f.diagnostics.some(x=>x.endsWith('reason=UI_RESOURCE_CURRENT')));
 assert.ok(f.diagnostics.some(x=>x.endsWith('reason=UI_RESOURCE_LEGACY')));
 assert.ok(f.diagnostics.some(x=>x.endsWith('reason=UI_RESOURCE_UNKNOWN')));
 assert.ok(f.diagnostics.every(x=>!x.includes('another-private-card')&&!x.includes(PROBE_URI_LEGACY)&&!x.includes(PROBE_URI)));
});

test('static probe registers only its exact fresh URI, serves inert text and cannot issue any download',async t=>{
 const f=await fixture(t,{staticOnly:true});
 const catalog=(await (await f.call('tools/list',{})).json()).result.tools;
 const tool=catalog.find(x=>x.name===PROBE_NAME);
 assert.equal(tool._meta.ui.resourceUri,STATIC_PROBE_URI);
 assert.equal(tool._meta['ui/resourceUri'],STATIC_PROBE_URI);
 assert.equal(tool._meta['openai/outputTemplate'],STATIC_PROBE_URI);
 assert.deepEqual(tool._meta.securitySchemes,[{type:'oauth2',scopes:['hosting:read']}]);
 assert.equal(tool.inputSchema.properties.source.const,'self_test');
 for(const v of [false,true]){
  const list=ListResourcesResultSchema.parse((await (await f.call('resources/list',{},true,v)).json()).result);
  assert.deepEqual(list.resources.map(x=>x.uri),[STATIC_PROBE_URI]);
  const result=await (await f.call('resources/read',{uri:STATIC_PROBE_URI},true,v)).json();
  const [card]=ReadResourceResultSchema.parse(result.result).contents;
  assert.equal(card.uri,STATIC_PROBE_URI);
  assert.equal(card.mimeType,'text/html;profile=mcp-app');
  assert.match(card.text,/Statische controle 54-K/);
  assert.doesNotMatch(card.text,/<(?:script|a|iframe|button|link|img)\b|https?:|(?:href|src)=/i);
  assert.equal(card._meta,undefined);
  for(const uri of [PROBE_URI,PROBE_URI_LEGACY])assert.equal((await (await f.call('resources/read',{uri},true,v)).json()).error.code,-32602);
 }
 assert.equal((await f.call('resources/read',{uri:STATIC_PROBE_URI},false)).status,401);
 const out=(await f.make()).result;
 assert.deepEqual(out.structuredContent,{status:'STATIC_CARD_PROBE_READY',website_changed:false});
 assert.equal(out._meta,undefined);
 assert.equal((await f.http('https://hmp.example.test/_hmp/download-probe/'+('A'.repeat(43)))).status,404);
 assert.equal((await (await f.call('tools/call',{name:PROBE_NAME,arguments:{source:'staging_fixture'}})).json()).result.isError,true);
 assert.ok(f.diagnostics.some(x=>x.endsWith('reason=UI_RESOURCE_STATIC')));
 assert.ok(f.diagnostics.every(x=>!x.includes(STATIC_PROBE_URI)));
});

test('both UI tool descriptors match the resource markers emitted by the official registration helper',()=>{
 const download=TOOLS.find(x=>x.name===PROBE_NAME);
 for(const [tool,uri] of [[download,PROBE_URI],[staticCardTool(download),STATIC_PROBE_URI]]){
  const input={...tool,_meta:{...tool._meta}};
  delete input._meta['ui/resourceUri'];
  let emitted;
  registerAppTool({registerTool(_name,descriptor){emitted=descriptor;}},tool.name,input,()=>{});
  assert.deepEqual(tool._meta,emitted._meta);
  assert.equal(tool._meta['ui/resourceUri'],uri);
 }
});

test('widgetless MCP resource link serves one exact immutable public PNG and no website files',async t=>{
 const off=await fixture(t,{probe:false});
 const on=await fixture(t,{probe:false,linkOnly:true});
 const request={name:LINK_PROBE_NAME,arguments:{}};
 const localHref='https://hmp.example.test'+LINK_PROBE_RAW_PATH;
 const preview='https://hmp.example.test'+LINK_PROBE_PATH;
 const chatHref=localHref+'?utm_source=chatgpt.com';
 for(const href of [localHref,chatHref,preview])assert.equal((await off.http(href)).status,404);
 assert.ok(!(await (await off.call('tools/list')).json()).result.tools.some(x=>x.name===LINK_PROBE_NAME));
 assert.equal((await on.call('tools/call',request,false)).status,401);
 const bad=await (await on.call('tools/call',{...request,arguments:{site:'test.example.com'}})).json();
 assert.equal(bad.result.structuredContent.reason,'INVALID_ARGUMENTS');
 const reply=(await (await on.call('tools/call',request)).json()).result;
 assert.equal(reply.structuredContent.href,localHref);
 assert.equal(reply.structuredContent.website_changed,false);
 assert.equal(reply._meta,undefined);
 assert.deepEqual(ResourceLinkSchema.parse(reply.content[1]),{type:'resource_link',uri:localHref,name:'hmp-proef.bin',mimeType:'application/octet-stream',size:72});
 for(const forbidden of [localHref+'?x=1',chatHref+'&x=1',localHref+'?utm_source=other',localHref+'/other.txt','https://hmp.example.test/_hmp/synthetic-fixture/v1/other.png']){
  assert.equal((await on.http(forbidden)).status,404);
 }
 assert.equal((await on.http(localHref,'POST')).status,404);
 for(const href of [localHref,chatHref,preview]){
  const file=await on.http(href);
  assert.equal(file.status,200);
  assert.equal(file.headers.get('content-type'),href===preview?'image/png':'application/octet-stream');
  assert.equal(file.headers.get('content-disposition'),"attachment; filename=\""+(href===preview?'hmp-proef.png':'hmp-proef.bin')+'"');
  assert.equal(file.headers.get('x-content-type-options'),'nosniff');
  assert.equal(file.headers.get('cache-control'),href===preview?'private, no-store':'private, no-store, no-transform');
  assert.equal(file.headers.get('x-hmp-fixture-route'),href===preview?undefined:'opaque-v1');
  const data=Buffer.from(await file.arrayBuffer());assert.equal(data.length,72);
  assert.equal(sha(data),BINARY_QA_SHA256);
 }
});

test('one embedded synthetic blob is owner-scoped and never gets an anonymous or MCP resource URL',async t=>{
 const on=await fixture(t,{probe:false,privateOnly:true}),off=await fixture(t,{probe:false});
 const args={name:PRIVATE_PROBE_NAME,arguments:{}};
 const call=(f,a={},actor=true)=>f.call('tools/call',{...args,arguments:a},actor);
 const disabled=await (await call(off)).json();
 assert.equal(disabled.result.structuredContent.reason,'UNKNOWN_OR_DISABLED_TOOL');
 assert.equal((await call(on,{},false)).status,401);
 assert.equal((await call(on,{},'fixture-other')).status,403);
 assert.equal((await call(on,{},'fixture-no-read')).status,403);
 assert.equal((await (await call(on,{path:'anything'})).json()).result.structuredContent.reason,'INVALID_ARGUMENTS');
 const response=await call(on),{result}=await response.json();
 assert.equal(response.headers.get('cache-control'),'no-store');
 assert.equal(result.structuredContent.status,'PRIVATE_SYNTHETIC_BLOB_RETURNED');
 assert.equal(result.structuredContent.sha256,BINARY_QA_SHA256);
 assert.equal(result.structuredContent.website_changed,false);
 assert.equal(Object.hasOwn(result.structuredContent,'href'),false);
 assert.equal(result.content.length,2);
 const {resource}=EmbeddedResourceSchema.parse(result.content[1]);
 assert.equal(resource.uri,PRIVATE_PROBE_URI);
 assert.equal(resource.mimeType,'application/octet-stream');
 assert.equal(result.content[0].text.includes(resource.blob),false);
 const payload=Buffer.from(resource.blob,'base64');
 assert.equal(payload.length,72);assert.equal(sha(payload),BINARY_QA_SHA256);
 assert.equal((await on.http('https://hmp.example.test'+LINK_PROBE_RAW_PATH)).status,404);
 assert.equal((await (await on.call('resources/read',{uri:PRIVATE_PROBE_URI})).json()).error.code,-32601);
});
