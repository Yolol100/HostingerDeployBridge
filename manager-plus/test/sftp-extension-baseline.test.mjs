import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createSftpReader,EXTENSION_BASELINE_FILES} from '../src/sftp-read.mjs';
import {CANARY_SITE} from '../src/sftp-write-canary.mjs';
import {handler,EXTENSION_BASELINE_TOOL} from '../src/server.mjs';
import {sha} from '../src/security.mjs';
const parent='concept-webactueel-4.com',account='u123',root='/home/u123/domains/'+parent+'/public_html/test';
const conf={parent,account,root,order:12};
const files=Object.keys(EXTENSION_BASELINE_FILES);
const data=Buffer.from('Only local synthetic bytes.\n');
function setup({enabled=true,mode=0o100644,fileUid=7,drift=false,providerRoot=root}={}){
 const touched=[];let dials=0,stats=0;
 const fs={
  realpath:(p,cb)=>cb(null,p),
  lstat:(p,cb)=>{const isFile=files.some(f=>p===root+'/'+f);cb(null,isFile?fileStat(mode,fileUid):{uid:7,isDirectory:()=>true,isFile:()=>false});},
  open:(p,flag,cb)=>{assert.equal(flag,'r');assert.ok(files.some(f=>p===root+'/'+f));touched.push(p);cb(null,p);},
  fstat:(_h,cb)=>cb(null,fileStat(++stats>1&&drift?0o100600:mode,fileUid)),
  read:(_h,b,off,n,pos,cb)=>{assert.equal(pos,0);data.copy(b,off,0,n);cb(null,n);},
  close:(_h,cb)=>cb()
 };
 function fileStat(mode,uid){return {uid,gid:8,isFile:()=>true,isDirectory:()=>false,mode,size:data.length,mtime:20};}
 const reader=createSftpReader({bindings:new Map([[CANARY_SITE,conf]]),provider:{resolve:async()=>({...conf,root:providerRoot,domain:CANARY_SITE})},
  extensionBaselineEnabled:enabled,clientFactory:()=>{dials++;const c=new EventEmitter();c.connect=()=>queueMicrotask(()=>c.emit('ready'));c.sftp=cb=>cb(null,fs);c.destroy=()=>{};return c;}});
 return {reader,touched,dials:()=>dials};
}

test('only the two fixed staging files yield metadata and exact hashes, not text or owner ID',async()=>{
 const m=setup();
 for(const [index,file] of files.entries()){
  const r=await m.reader.inspectExtensionBaseline(CANARY_SITE,file);
  assert.equal(r.status,'STAGING_EXTENSION_BASELINE_VERIFIED');
  assert.equal(r.mode,'0644');assert.equal(r.sha256,sha(data));assert.equal(r.kind,['theme_css','plugin_readme'][index]);
  assert.equal(r.exact_bytes_verified,true);assert.equal(r.ownership_verified,true);assert.equal(r.website_changed,false);
  assert.ok(!('uid' in r)&&!('content' in r)&&!('gid' in r));
 }
 assert.deepEqual(m.touched,files.map(file=>root+'/'+file));
});
test('default-off, exact stage and exact pathname enforced before SFTP',async()=>{
 const off=setup({enabled:false});await assert.rejects(off.reader.inspectExtensionBaseline(CANARY_SITE,files[0]),{code:'EXTENSION_BASELINE_NOT_ENABLED'});assert.equal(off.dials(),0);
 const m=setup();
 await assert.rejects(m.reader.inspectExtensionBaseline(parent,files[1]),{code:'EXTENSION_BASELINE_NOT_ENABLED'});
 await assert.rejects(m.reader.inspectExtensionBaseline(CANARY_SITE,'wp-content/index.php'),{code:'EXTENSION_BASELINE_PATH_NOT_ALLOWED'});
 assert.equal(m.dials(),0);
 const wrong=setup({providerRoot:root+'/other'});
 await assert.rejects(wrong.reader.inspectExtensionBaseline(CANARY_SITE,files[0]),{code:'SFTP_SCOPE_MISMATCH'});
 assert.equal(wrong.dials(),0);
});
test('unverified ownership or unsafe mode stops before opening a file, metadata changes stop the read',async()=>{
 for(const cfg of [{fileUid:11},{mode:0o100664},{mode:0o104644}]){
  const m=setup(cfg);
  await assert.rejects(m.reader.inspectExtensionBaseline(CANARY_SITE,files[0]),{code:'EXTENSION_BASELINE_FILE_METADATA_UNVERIFIED'});
  assert.deepEqual(m.touched,[]);
 }
 const m=setup({drift:true});await assert.rejects(m.reader.inspectExtensionBaseline(CANARY_SITE,files[0]),{code:'SFTP_READ_CHANGED'});
});
test('read scope accepted, extra arguments refused and no writes exposed',async()=>{
 const m=setup();const call=handler({storage:{},policies:new Map(),sftp:m.reader});const actor={subject:'owner',scopes:new Set(['hosting:read'])};
 const args={site:CANARY_SITE,path:files[0]};
 await assert.rejects(call(EXTENSION_BASELINE_TOOL,{...args,content:'not supported'},actor),{code:'INVALID_ARGUMENTS'});
 assert.equal(m.dials(),0);assert.equal((await call(EXTENSION_BASELINE_TOOL,args,actor)).website_changed,false);
});
