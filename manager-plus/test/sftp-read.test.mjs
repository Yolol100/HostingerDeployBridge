import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createHash} from 'node:crypto';
import ssh2 from 'ssh2';
import {createSftpReader,packageSaveSettings,packageSaveTargets,sftpConfig} from '../src/sftp-read.mjs';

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
function build({verified=identity,serverKey=hostKey,fs={},contents=original,packageCoreButtons=false,packageDownloadTargets}={}){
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
 const bindings=sftpConfig(env());
 return {calls,reader:createSftpReader({bindings,packageCoreButtons,packageDownloadTargets:packageDownloadTargets?.(bindings),provider:{resolve:async()=>verified},clientFactory:()=>c})};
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

test('real local SSH protocol: Ed25519 auth, SFTP binary packet read and pin rejection',async()=>{
 const host=ssh2.utils.generateKeyPairSync('ed25519');
 const hostPublic=ssh2.utils.parseKey(host.public).getPublicSSH();
 const clients=new Set();
 const installed=ssh2.utils.parseKey(key);
 const {STATUS_CODE,OPEN_MODE}=ssh2.utils.sftp;
 const server=new ssh2.Server({hostKeys:[host.private]},conn=>{
  clients.add(conn);conn.on('error',()=>{});conn.once('close',()=>clients.delete(conn));
  conn.on('authentication',ctx=>{
   if(ctx.method!=='publickey'||ctx.username!==account||!ctx.key.data.equals(installed.getPublicSSH()))return ctx.reject(['publickey']);
   if(ctx.signature&&!installed.verify(ctx.blob,ctx.signature,ctx.hashAlgo))return ctx.reject(['publickey']);
   ctx.accept();
  });
  conn.on('ready',()=>conn.on('session',accept=>{
   const session=accept();session.on('sftp',accept=>{
    const f=accept(),remote=root+'/'+file,handle=Buffer.from('pilot');
    const attrs={mode:0o100644,size:original.length,mtime:10,atime:10};
    f.on('REALPATH',(id,p)=>[root,remote].includes(p)?f.name(id,[{filename:p,longname:p,attrs}]):f.status(id,STATUS_CODE.NO_SUCH_FILE));
    f.on('LSTAT',(id,p)=>p===remote?f.attrs(id,attrs):f.status(id,STATUS_CODE.NO_SUCH_FILE));
    f.on('OPEN',(id,p,flags)=>p===remote&&flags===OPEN_MODE.READ?f.handle(id,handle):f.status(id,STATUS_CODE.PERMISSION_DENIED));
    f.on('FSTAT',(id,h)=>h.equals(handle)?f.attrs(id,attrs):f.status(id,STATUS_CODE.FAILURE));
    f.on('READ',(id,h,off,n)=>h.equals(handle)?f.data(id,original.subarray(off,off+n)):f.status(id,STATUS_CODE.FAILURE));
    f.on('CLOSE',id=>f.status(id,STATUS_CODE.OK));
   });
  }));
 });
 await new Promise((ok,no)=>{server.once('error',no);server.listen(0,'127.0.0.1',ok);});
 try{
  const port=server.address().port;
  const clientFactory=()=>{
   const c=new ssh2.Client(),real=c.connect.bind(c);
   c.connect=o=>real({...o,host:'127.0.0.1',port});
   return c;
  };
  const bindings=sftpConfig(env([{...config,fingerprint:'SHA256:'+createHash('sha256').update(hostPublic).digest('base64').replace(/=$/,'')}]));
  const r=createSftpReader({bindings,provider:{resolve:async()=>identity},clientFactory});
  assert.equal((await r.read(site,file)).sha256,createHash('sha256').update(original).digest('hex'));
  const mismatched=createSftpReader({bindings:sftpConfig(env()),provider:{resolve:async()=>identity},clientFactory});
  await assert.rejects(mismatched.read(site,file),{code:'SFTP_CONNECTION_FAILED'});
 }finally{
  for(const c of clients)c.end();
  await new Promise(ok=>server.close(ok));
 }
});
test('private key file route is separate from environment secrets',()=>{
 const settings={HMP_SFTP_TEST_BINDINGS:JSON.stringify([config]),HMP_SFTP_PRIVATE_DIR:'/home/u999/.ssh'};
 let invoked=0;
 const readProtectedKey=(dir,slot)=>{invoked++;assert.equal(dir,settings.HMP_SFTP_PRIVATE_DIR);assert.equal(slot,1);return Buffer.from(key);};
 assert.equal(sftpConfig(settings,{readProtectedKey}).size,1);
 assert.equal(invoked,1);
 assert.throws(()=>sftpConfig({...settings,...env()},{readProtectedKey}),{code:'AMBIGUOUS_SFTP_KEY_SOURCE'});
 assert.throws(()=>sftpConfig({...settings,HMP_SFTP_PRIVATE_DIR:'/tmp'}),{code:'INVALID_SFTP_KEY_DIRECTORY'});
});
test('a primary site probe requires an exact public fixture and gives hash only',async()=>{
 const publicRoot='/home/u123/domains/example.com/public_html';
 const publicFile='license.txt',digest=createHash('sha256').update(original).digest('hex');
 const row={...config,site:parent,root:publicRoot,files:[publicFile],public_probe_sha256:digest};
 const clientFactory=()=>{
  const c=new EventEmitter();
  c.connect=o=>{assert.equal(o.hostVerifier(hostKey),true);c.emit('ready');};
  c.sftp=cb=>cb(null,{realpath:(p,d)=>d(null,p),lstat:(p,d)=>{assert.equal(p,publicRoot+'/'+publicFile);d(null,stat());},open:(p,m,d)=>{assert.equal(m,'r');d(null,Buffer.from('test'));},fstat:(h,d)=>d(null,stat()),read:(h,b,off,n,pos,d)=>{original.copy(b,off,pos,pos+n);d(null,n);},close:(h,d)=>d()});
  c.destroy=()=>{};
  return c;
 };
 const provider={resolve:async()=>({domain:parent,parent,order,account,root:publicRoot})};
 const f=x=>createSftpReader({bindings:sftpConfig(env([x])),provider,clientFactory});
 assert.deepEqual(await f(row).read(parent,publicFile),{path:publicFile,size_bytes:original.length,sha256:digest,source:'sftp_public_probe_read_only'});
 await assert.rejects(f({...row,public_probe_sha256:'0'.repeat(64)}).read(parent,publicFile),{code:'SFTP_PUBLIC_DIGEST_MISMATCH'});
 await assert.rejects(f(row).read(parent,'robots.txt'),{code:'SFTP_TEST_FILE_NOT_ALLOWED'});
 assert.throws(()=>sftpConfig(env([{...row,public_probe_sha256:undefined}])),{code:'SFTP_PUBLIC_DIGEST_REQUIRED'});
 assert.throws(()=>sftpConfig(env([{...row,files:['notes.txt']}])),{code:'INVALID_SFTP_PUBLIC_PROBE'});
});

test('exact public theme CSS is opt-in, restricted to pinned paths and never returned on digest change',async()=>{
 const cssPath='wp-content/themes/example/assets/header.css';
 const publicRoot='/home/u123/domains/example.com/public_html';
 const digest=createHash('sha256').update(original).digest('hex');
 const row={...config,site:parent,root:publicRoot,files:['license.txt'],public_probe_sha256:digest,public_theme_css:[{path:cssPath,sha256:digest}]};
 const provider={resolve:async()=>({domain:parent,parent,order,account,root:publicRoot})};
 const clientFactory=()=>{
  const c=new EventEmitter();c.connect=o=>{assert.equal(o.hostVerifier(hostKey),true);c.emit('ready');};
  c.sftp=cb=>cb(null,{realpath:(p,d)=>d(null,p),lstat:(p,d)=>d(null,p===publicRoot+'/'+cssPath?stat():{isDirectory:()=>true}),open:(p,m,d)=>{assert.equal(m,'r');d(null,Buffer.from('test'));},fstat:(h,d)=>d(null,stat()),read:(h,b,off,n,pos,d)=>{original.copy(b,off,pos,pos+n);d(null,n);},close:(h,d)=>d()});
  c.destroy=()=>{};return c;
 };
 const f=x=>createSftpReader({bindings:sftpConfig(env([x])),provider,clientFactory});
 const result=await f(row).read(parent,cssPath);
 assert.equal(result.source,'sftp_public_theme_css_exact_read_only');assert.equal(result.exact_bytes_verified,true);
 assert.ok(Buffer.from(result.content).equals(original));
 await assert.rejects(f({...row,public_theme_css:[{path:cssPath,sha256:'0'.repeat(64)}]}).read(parent,cssPath),{code:'SFTP_PUBLIC_DIGEST_MISMATCH'});
 await assert.rejects(f(row).read(parent,'wp-content/themes/example/assets/other.css'),{code:'SFTP_TEST_FILE_NOT_ALLOWED'});
 assert.throws(()=>sftpConfig(env([{...row,public_theme_css:[{path:'wp-content/themes/example/functions.php',sha256:digest}]}])),{code:'INVALID_SFTP_PUBLIC_THEME_PATH'});
});

test('secondary staging identity inherits enrolled package credentials only and keeps exact-file scope',async()=>{
 const extra={site:'qa.example.org',parent:'example.org',order,root:'/home/u123/domains/example.org/public_html/qa',files:['license.txt']};
 const settings=rows=>({...env(),HMP_SFTP_ADDITIONAL_STAGING_BINDINGS:JSON.stringify(rows)});
 const bindings=sftpConfig(settings([extra]));
 const copy=bindings.get(extra.site),base=bindings.get(site);
 assert.equal(copy.account,base.account);
 assert.equal(copy.privateKey,base.privateKey);
 assert.equal(copy.pin,base.pin);
 assert.deepEqual([...copy.files],['license.txt']);
 assert.equal(copy.publicDigest,undefined);
 const bad=[
  {...extra,order:987},
  {...extra,key_slot:2},
  {...extra,root:'/home/u987/domains/example.org/public_html/qa'},
  {...extra,root:'/home/u123/domains/example.org/public_html'},
  {...extra,site:extra.parent},
  {...extra,site:'qa.example.com',parent:'example.com',root:root+'/nested'},
  {...extra,files:['wp-config.php']}
 ];
 for(const row of bad)assert.throws(()=>sftpConfig(settings([row])));
 assert.throws(()=>sftpConfig(settings([extra,extra])));
 assert.throws(()=>sftpConfig({HMP_SFTP_ADDITIONAL_STAGING_BINDINGS:JSON.stringify([extra])}),{code:'SFTP_PACKAGE_BINDINGS_REQUIRED'});
 const missingAccount=createSftpReader({bindings,provider:{resolve:async()=>({...copy,domain:extra.site,account:'u999'})},clientFactory:()=>assert.fail('must not open SSH')});
 await assert.rejects(missingAccount.read(extra.site,'license.txt'),{code:'SFTP_SCOPE_MISMATCH'});
 await assert.rejects(missingAccount.read(extra.site,'notes.txt'),{code:'SFTP_TEST_FILE_NOT_ALLOWED'});
});


test('package download configuration permits one exact aligned staging root per distinct package',()=>{
 const a='test.one.example',b='test.two.example';
 const binding=(site,parent,order)=>({site,parent,order,account:'u11',root:'/home/u11/domains/'+parent+'/public_html/test'});
 const aa=binding(a,'one.example',11), bb=binding(b,'two.example',22);
 const bindings=new Map([[a,aa],[b,bb]]), staging=new Map([[a,{...aa}],[b,{...bb}]]);
 assert.deepEqual([...packageSaveTargets(JSON.stringify([a,b]),bindings,staging).keys()],[a,b]);
 for(const raw of ['oops',JSON.stringify([a,a]),JSON.stringify(['one.example']),JSON.stringify(['test.outside.example'])])
  assert.throws(()=>packageSaveTargets(raw,bindings,staging),/PACKAGE_SAVE_CONFIG_INVALID/);
 assert.throws(()=>packageSaveTargets(JSON.stringify([a,b]),new Map([[a,aa],[b,{...bb,order:11}]]),staging),/PACKAGE_SAVE_CONFIG_INVALID/);
 assert.throws(()=>packageSaveTargets(JSON.stringify([a]),bindings,new Map([[a,{...aa,root:aa.root+'/changed'}]])),/PACKAGE_SAVE_CONFIG_INVALID/);
});


test('core buttons fixture config is opt-in, exactly one approved staging site, no custom path or digest',()=>{
 const bindings=new Map([[site,config]]), staging=new Map([[site,{...config}]]);
 assert.equal(packageSaveSettings(JSON.stringify([site]),bindings,staging).coreButtons,false);
 const row={site,fixture:'wp-core-buttons-6x'};
 assert.deepEqual(packageSaveSettings(JSON.stringify([row]),bindings,staging),{targets:bindings,coreButtons:true});
 for(const value of [[row,row],[row,site],[{...row,path:'wp-config.php'}],[{...row,sha256:'other'}],[{...row,site:parent}],[{...row,fixture:'other'}]])
  assert.throws(()=>packageSaveSettings(JSON.stringify(value),bindings,staging));
});
test('core fixture does not access SFTP when an exact account, order, root, or type differs',async()=>{
 for(const wrong of [{domain:parent},{parent:'wrong.example.com'},{account:'u999'},{order:999},{root:root+'/wrong'},{type:'node'}]){
  const x=build({verified:{...identity,type:'other',...wrong},packageCoreButtons:true,packageDownloadTargets:b=>b});
  await assert.rejects(x.reader.readPackageDownloadLicense(site),{code:'SFTP_SCOPE_MISMATCH'});
  assert.equal(x.calls.length,0);
 }
});
test('separately approved core route still rejects a public site and undigested content',async()=>{
 const fake=Buffer.alloc(6061,65), attrs={...stat(fake.length),uid:1,gid:1,mode:0o644};
 const dir={isDirectory:()=>true,isFile:()=>false,uid:1};
 const x=build({contents:fake,verified:{...identity,type:'other'},packageCoreButtons:true,packageDownloadTargets:b=>b,
  fs:{lstat:(path,cb)=>cb(null,path.endsWith('/buttons.min.css')?attrs:dir),fstat:(h,cb)=>cb(null,attrs)}});
 await assert.rejects(x.reader.readPackageDownloadLicense(parent),{code:'PACKAGE_SAVE_SITE_NOT_ALLOWED'});
 assert.equal(x.calls.length,0);
 await assert.rejects(x.reader.readPackageDownloadLicense(site),{code:'PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED'});
 assert.deepEqual(x.calls.filter(c=>c[0]==='open'),[['open',root+'/wp-includes/css/buttons.min.css','r']]);
});


test('choice mode rejects non-core paths, duplicates, unbounded sizes and additional options',()=>{
 const binding=new Map([[site,config]]), staging=new Map([[site,{...config}]]);
 const files=['wp-includes/css/buttons.min.css','wp-admin/css/l10n.min.css'].map((path,i)=>({path,size:20+i,sha256:'a'.repeat(64)}));
 const row={site,fixture:'pinned-core-css-selection',files};
 assert.equal(packageSaveSettings(JSON.stringify([row]),binding,staging).approvedCss.get(site).files.size,2);
 for(const replacement of [{path:'wp-config.php'},{path:'wp-includes/css/../test.min.css'},{path:files[0].path},{path:'wp-admin/css/l10n.min.css\n'},{size:32769},{sha256:'bad'},{dest:'elsewhere'}])
  assert.throws(()=>packageSaveSettings(JSON.stringify([{...row,files:[files[0],{...files[1],...replacement}]}]),binding,staging));
 assert.throws(()=>packageSaveSettings(JSON.stringify([row,site]),binding,staging));
});


test('each selectable site must pin its own type, unique package, paths and integrity',()=>{
 const b='stage.another.example', mapped={...config,site:b,parent:'another.example',order:338,root:'/home/u123/domains/another.example/public_html/stage'};
 const bindings=new Map([[site,config],[b,mapped]]), staging=new Map([[site,{...config}],[b,{...mapped}]]);
 const paths=['wp-includes/css/buttons.min.css','wp-admin/css/l10n.min.css'];
 const row=(site,type,sha)=>({site,fixture:'pinned-core-css-selection',type,files:paths.map(path=>({path,sha256:sha.repeat(64),size:100}))});
 const first=row(site,'wordpress','a'),second=row(b,'other','b');
 const r=packageSaveSettings(JSON.stringify([first,second]),bindings,staging);
 assert.equal(r.approvedCss.get(site).type,'wordpress');
 assert.equal(r.approvedCss.get(b).files.get(paths[0]).sha256,'b'.repeat(64));
 for(const wrong of [{...second,type:null},{...second,type:'node'},{...second,type:undefined},{...second,site}]){
  assert.throws(()=>packageSaveSettings(JSON.stringify([first,wrong]),bindings,staging));
 }
 assert.throws(()=>packageSaveSettings(JSON.stringify([first,second]),new Map([[site,config],[b,{...mapped,order:config.order}]]),staging));
});
