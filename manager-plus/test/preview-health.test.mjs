import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {createPreviewHealthServer} from '../src/preview-health.mjs';

const origin='https://example-preview-health.hostingersite.com';
const host=new URL(origin).host;
const appOrigin='https://ambient-red-salmon-75.hostingersite.com';
function request(port,{path='/healthz',method='GET',headers={}}={}){
 return new Promise((resolve,reject)=>{
  const req=http.request({hostname:'127.0.0.1',port,path,method,headers:{Host:host,...headers}},res=>{
   let data='';res.setEncoding('utf8');
   res.on('data',chunk=>{data+=chunk;});
   res.on('end',()=>{try{resolve({body:JSON.parse(data),status:res.statusCode,headers:res.headers});}catch(error){reject(error);}});
  });
  req.on('error',reject);req.end();
 });
}

test('preview origin must be one canonical, separate Hostinger hostname',()=>{
 for(const publicUrl of ['',undefined,'*','https://*.hostingersite.com',origin+'\n',
  origin+'/',origin+'/healthz',origin+'?x=1',origin+':443',origin.replace('https:','http:'),
  'https://a.b.hostingersite.com','https://preview.hostingersite.com.evil.test',
  'https://evil.test@example-preview-health.hostingersite.com',appOrigin]){
  assert.throws(()=>createPreviewHealthServer({publicUrl,appPublicUrl:appOrigin}),/INVALID_PREVIEW_PUBLIC_URL/);
 }
 assert.throws(()=>createPreviewHealthServer({publicUrl:origin,appPublicUrl:origin+'/mcp'}),/INVALID_PREVIEW_PUBLIC_URL/);
});

test('exact preview health replies minimally; other hosts, origins and app routes stay closed',async t=>{
 const s=createPreviewHealthServer({publicUrl:origin,appPublicUrl:appOrigin}).listen(0,'127.0.0.1');
 t.after(()=>s.close());await once(s,'listening');const {port}=s.address();
 const response=await request(port);
 assert.equal(response.status,200);assert.deepEqual(response.body,{status:'preview_health_only'});
 assert.equal(response.headers['cache-control'],'no-store');
 assert.equal(response.headers['access-control-allow-origin'],undefined);
 assert.equal((await request(port,{headers:{Origin:origin}})).status,200);
 for(const headers of [{Host:new URL(appOrigin).host},{Host:'random.hostingersite.com'},
  {Host:'random.hostingersite.com','X-Forwarded-Host':host},{Origin:'https://chatgpt.com'},{Origin:'null'}]){
  const rejected=await request(port,{headers});
  assert.equal(rejected.status,403);assert.equal(rejected.body.error,'INVALID_HOST_OR_ORIGIN');
 }
 for(const path of ['/','/mcp','/oauth/github/start','/oauth/github/callback','/oauth/theme-download',
  '/.well-known/oauth-protected-resource/mcp','/token','/healthz?x=1']){
  const rejected=await request(port,{path,headers:{Authorization:'Bearer no-real-token',Cookie:'fake=cookie'}});
  assert.equal(rejected.status,404);
  assert.equal(rejected.headers['www-authenticate'],undefined);
  assert.equal(rejected.headers['set-cookie'],undefined);
 }
 assert.equal((await request(port,{method:'POST'})).status,404);
});

test('hosting wrapper starts only diagnostics in explicit preview mode without OAuth credentials',{timeout:10000},async t=>{
 const free=net.createServer().listen(0,'127.0.0.1');
 await once(free,'listening');const {port}=free.address();
 await new Promise(resolve=>free.close(resolve));
 const child=spawn(process.execPath,['--input-type=module','--eval','await import("./src/start.mjs")'],{
  cwd:new URL('../',import.meta.url),
  // This incomplete production OAuth configuration cannot start an OAuth service.
  env:{PATH:process.env.PATH,PORT:String(port),HMP_PREVIEW_PUBLIC_URL:origin,
   HMP_PUBLIC_URL:appOrigin,HMP_AUTH_MODE:'hostinger-oauth'},
  stdio:['ignore','pipe','pipe']
 });
 t.after(async()=>{if(child.exitCode===null&&child.signalCode===null){child.kill();await once(child,'exit');}});
 await new Promise((resolve,reject)=>{
  let output='';
  const timer=setTimeout(()=>reject(Error('Preview entry did not listen')),5000);
  const done=error=>{clearTimeout(timer);error?reject(error):resolve();};
  child.on('error',done);
  child.on('exit',code=>done(Error('Preview entry exited: '+code)));
  child.stdout.on('data',chunk=>{output+=chunk;if(output.includes('Hostinger Manager Plus preview_health_only'))done();});
 });
 assert.equal((await request(port)).status,200);
 assert.equal((await request(port,{path:'/mcp'})).status,404);
 assert.equal((await request(port,{headers:{Host:new URL(appOrigin).host}})).status,403);
});
