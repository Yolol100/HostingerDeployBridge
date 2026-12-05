import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createHash} from 'node:crypto';
import ssh2 from 'ssh2';
import {createSftpReader,sftpConfig} from '../src/sftp-read.mjs';

const site='test.example.com',parent='example.com',account='u123',order=123;
const root='/home/u123/domains/example.com/public_html/test';
const file='probe.txt', hostKey=Buffer.from('synthetic-host-key');
const pin=createHash('sha256').update(hostKey).digest();
const config={site,parent,account,order,root,ip:'1.1.1.1',fingerprint:'SHA256:'+pin.toString('base64').slice(0,-1),key_slot:1,files:[file]};
const key=ssh2.utils.generateKeyPairSync('ed25519').private;
const env=(rows=[config])=>({HMP_SFTP_TEST_BINDINGS:JSON.stringify(rows),HMP_SFTP_KEY_1_BASE64:Buffer.from(key).toString('base64')});
const identity={domain:site,parent,account,order,root};
const original=Buffer.from('\uFEFFtest\r\nline 2\r\n');
const stat=(size=original.length,mtime=10)=>({size,mtime,isFile:()=>true,isDirectory:()=>false});
function build({verified=identity,serverKey=hostKey,fs={},contents=original}={}){
 const calls=[];
 const sftp={
  realpath:(p,cb)=>cb(null,p),
  lstat:(p,cb)=>cb(null,stat(contents.length)),
  open:(p,mode,cb)=>{calls.push(['open',p,mode]);cb(null,Buffer.from('handle'));},
  fstat:(h,cb)=>cb(null,stat(contents.length)),
  read:(h,b,offset,n,pos,cb)=>{contents.copy(b,offset,pos,pos+n);cb(null,n,b,pos);},
  close:(h,cb)=>{calls.push(['close']);cb();},
  ...fs
 };
 const c=new EventEmitter();
 c.connect=o=>{calls.push(['connect',o.host,o.port,o.username]);assert.equal(o.password,undefined);if(o.hostVerifier(serverKey))c.emit('ready');else c.emit('error',new Error('host mismatch'));};
 c.sftp=cb=>cb(null,sftp);
 c.destroy=()=>calls.push(['destroy']);
 return {calls,reader:createSftpReader({bindings:sftpConfig(env()),provider:{resolve:async()=>verified},clientFactory:()=>c})};
}
test('positive: exact UTF-8 content and SHA-256, read only, pinned host',async()=>{
 const {reader,calls}=build();
 const result=await reader.read(site,file);
 assert.equal(result.content,original.toString());
 assert.equal(result.size_bytes,original.length);
 assert.equal(result.sha256,createHash('sha256').update(original).digest('hex'));
 assert.deepEqual(calls,[['connect','1.1.1.1',65002,account],['open',root+'/'+file,'r'],['close'],['destroy']]);
});
test('rejects scope drift, parent and unapproved paths before SSH',async()=>{
 const {reader,calls}=build({verified:{...identity,order:124}});
 await assert.rejects(reader.read(site,file),{code:'SFTP_SCOPE_MISMATCH'});
 await assert.rejects(reader.read(parent,file),{code:'SFTP_TEST_FILE_NOT_ALLOWED'});
 await assert.rejects(reader.read(site,'other.txt'),{code:'SFTP_TEST_FILE_NOT_ALLOWED'});
 await assert.rejects(reader.read(site,'../probe.txt'),{code:'PROTECTED_OR_UNSAFE_PATH'});
 assert.equal(calls.length,0);
});
test('host key mismatch closes transport without opening a file',async()=>{
 const {reader,calls}=build({serverKey:Buffer.from('other-server')});
 await assert.rejects(reader.read(site,file),{code:'SFTP_CONNECTION_FAILED'});
 assert.equal(calls.some(c=>c[0]==='open'),false);
 assert.deepEqual(calls.at(-1),['destroy']);
});
test('refuses symlinks and non-canonical roots',async()=>{
 const a=build({fs:{lstat:(p,cb)=>cb(null,{isFile:()=>false,isDirectory:()=>false})}});
 await assert.rejects(a.reader.read(site,file),{code:'SFTP_UNSAFE_PATH'});
 const b=build({fs:{realpath:(p,cb)=>cb(null,p+'/different')}});
 await assert.rejects(b.reader.read(site,file),{code:'SFTP_ROOT_MISMATCH'});
 assert.equal([...a.calls,...b.calls].some(c=>c[0]==='open'),false);
});
test('oversize, binary and changed content are rejected',async()=>{
 const a=build({fs:{fstat:(h,cb)=>cb(null,stat(65537))}});
 await assert.rejects(a.reader.read(site,file),{code:'SFTP_FILE_TOO_LARGE_OR_NOT_REGULAR'});
 const b=build({contents:Buffer.from([0xff])});
 await assert.rejects(b.reader.read(site,file),{code:'SFTP_FILE_NOT_UTF8'});
 const c=build({fs:{lstat:(p,cb)=>cb(null,stat(original.length,11))}});
 await assert.rejects(c.reader.read(site,file),{code:'SFTP_READ_CHANGED'});
});
test('inactive by default; configuration rejects internal IP, root mismatch and reused keys',()=>{
 assert.equal(sftpConfig({}).size,0);
 assert.throws(()=>sftpConfig(env([{...config,ip:'127.0.0.1'}])),{code:'INVALID_SFTP_HOST'});
 assert.throws(()=>sftpConfig(env([{...config,root:root.replace('/test','')} ])),{code:'INVALID_SFTP_TEST_ROOT'});
 assert.throws(()=>sftpConfig({...env([config,{...config,site:'test2.example.com',order:124,key_slot:2}]),HMP_SFTP_KEY_2_BASE64:Buffer.from(key).toString('base64')}),{code:'REUSED_SFTP_PRIVATE_KEY'});
});
