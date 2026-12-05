import test from 'node:test';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import http from 'node:http';
import { once } from 'node:events';
const releaseVersion=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8')).version;

test('Hostinger-style import starts the fail-closed HTTP server without a main-module match', {timeout:10000}, async t=>{
 const free=net.createServer();
 free.listen(0,'127.0.0.1');
 await once(free,'listening');
 const port=free.address().port;
 await new Promise((resolve,reject)=>free.close(err=>err?reject(err):resolve()));
 const child=spawn(process.execPath,['--input-type=module','--eval','await import("./src/start.mjs")'],{
  cwd:new URL('../',import.meta.url),
  env:{PATH:process.env.PATH,PORT:String(port),HMP_PUBLIC_URL:'https://backend.example.test',HMP_AUTH_MODE:'central-gateway-read-only',HMP_ENABLE_LOCAL_WRITES:'false',HMP_DURABLE_STATE_CONFIRMED:'false'},
  stdio:['ignore','pipe','pipe']
 });
 t.after(async()=>{if(child.exitCode===null&&child.signalCode===null){child.kill();await once(child,'exit');}});
 await new Promise((resolve,reject)=>{
  let output='';
  const timer=setTimeout(()=>reject(Error('Entry did not listen')),5000);
  const finish=(error)=>{clearTimeout(timer);error?reject(error):resolve();};
  child.on('error',finish);
  child.on('exit',(code)=>finish(Error('Entry exited: '+code)));
  child.stdout.on('data',chunk=>{output+=chunk;if(output.includes(`Hostinger Manager Plus ${releaseVersion} setup_required`))finish();});
 });
 const request=(path,host='backend.example.test')=>new Promise((resolve,reject)=>{
  http.get({hostname:'127.0.0.1',port,path,headers:{Host:host}},res=>{
   let body='';res.on('data',chunk=>body+=chunk);res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(body)}));
  }).on('error',reject);
 });
 assert.deepEqual(await request('/healthz'),{status:503,body:{service:'Hostinger Manager Plus',version:releaseVersion,status:'setup_required'}});
 assert.equal((await request('/mcp')).status,503);
 assert.equal((await request('/healthz','other.example.test')).status,403);
});
