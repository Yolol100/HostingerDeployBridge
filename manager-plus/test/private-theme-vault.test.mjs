import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createPrivateThemeVault} from '../src/private-theme-vault.mjs';

const bytes=Buffer.from('504b0506000000000000000000000000000000000000','hex');
const owner='12345',sha256=createHash('sha256').update(bytes).digest('hex');
async function fixture(t,sweepIntervalMs=30_000){
 const dir=await fs.mkdtemp(path.join(tmpdir(),'hmp-vault-test-'));
 t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const archive=path.join(dir,'verified.zip');await fs.writeFile(archive,bytes,{mode:0o600});
 let clock=1000;
 const vault=createPrivateThemeVault({root:dir,owner,now:()=>clock,sweepIntervalMs});
 t.after(()=>vault.stopSweep());
 const save=()=>vault.save(archive,{size_bytes:bytes.length,sha256});
 return {dir,vault,save,advance:ms=>{clock+=ms;}};
}
test('verified archive: same owner only, byte match, private permissions and expiry',async t=>{
 const f=await fixture(t),id=await f.save();
 await assert.rejects(f.vault.open(id,'9999'),/INSUFFICIENT_SCOPE/);
 await assert.rejects(f.save(),/ARCHIVE_VAULT_BUSY/);
 const opened=await f.vault.open(id,owner), chunks=[];
 for await(const c of opened.stream)chunks.push(c);
 assert.deepEqual(Buffer.concat(chunks),bytes);assert.equal(opened.sha256,sha256);
 const target=path.join(f.dir,'theme-verification',id,'theme.zip');
 assert.equal((await fs.stat(target)).mode&0o777,0o400);
 f.advance(300001);
 await assert.rejects(f.vault.open(id,owner),/ARCHIVE_RECEIPT_EXPIRED/);
 assert.notEqual(await f.save(),id);
 await assert.rejects(fs.stat(target),{code:'ENOENT'});
});
test('archive spool refuses modified file metadata and nonprivate storage',async t=>{
 const f=await fixture(t),id=await f.save();
 const zip=path.join(f.dir,'theme-verification',id,'theme.zip');
 await fs.chmod(zip,0o600);
 await assert.rejects(f.vault.open(id,owner),/ARCHIVE_RECEIPT_CHANGED/);
 await fs.chmod(f.dir,0o755);
 await assert.rejects(f.vault.describe(id,owner),/ARCHIVE_VAULT_ROOT/);
});
test('shared lock spans generation and cannot be bypassed by another vault worker',async t=>{
 const f=await fixture(t), alt=createPrivateThemeVault({root:f.dir,owner});t.after(()=>alt.stopSweep());
 let start,release;const entered=new Promise(r=>{start=r;});const hold=new Promise(r=>{release=r;});
 const first=f.vault.runJob(async()=>{start();await hold;});
 try{await entered;await assert.rejects(alt.runJob(()=>assert.fail('unexpected parallel job')),/ARCHIVE_VAULT_BUSY/);}
 finally{release();await first;}
 assert.equal(await alt.runJob(()=>17),17);
});
test('holder process exit releases the kernel lock without deleting the lock inode',async t=>{
 const f=await fixture(t);
 const source='import {createPrivateThemeVault} from '+JSON.stringify(new URL('../src/private-theme-vault.mjs',import.meta.url).href)
  +';const v=createPrivateThemeVault({root:process.argv[1],owner:"12345"});await v.runJob(async()=>{console.log("HOLDER_READY");await new Promise(()=>{});});';
 const w=spawn(process.execPath,['--input-type=module','-e',source,f.dir],{stdio:['ignore','pipe','pipe']});
 t.after(()=>w.kill('SIGKILL'));
 const data=await Promise.race([once(w.stdout,'data'),once(w,'exit').then(()=>{throw Error('holder exited early');})]);
 assert.match(String(data[0]),/HOLDER_READY/);
 const lock=path.join(f.dir,'theme-verification','writer.flock'), inode=(await fs.stat(lock)).ino;
 await assert.rejects(f.vault.runJob(()=>assert.fail('unexpected parallel job')),/ARCHIVE_VAULT_BUSY/);
 const exited=once(w,'exit');w.kill('SIGKILL');await exited;
 let id;
 for(let i=0;i<24;i++){
  try{id=await f.save();break;}catch(e){if(!/ARCHIVE_VAULT_BUSY/.test(e.message))throw e;await new Promise(r=>setTimeout(r,20));}
 }
 assert.ok(id);
 assert.equal((await fs.stat(lock)).ino,inode);
});
test('live sweeper prunes expired archive without waiting for another save',async t=>{
 const f=await fixture(t,25),id=await f.save();
 f.advance(300001);
 const p=path.join(f.dir,'theme-verification',id,'theme.zip');
 await assert.rejects(f.vault.open(id,owner),/ARCHIVE_RECEIPT_EXPIRED|ENOENT/);
 let gone=false;
 for(let i=0;i<30;i++){
  await new Promise(r=>setTimeout(r,20));
  try{await fs.access(p);}catch(e){if(e.code!=='ENOENT')throw e;gone=true;break;}
 }
 assert.equal(gone,true);
});
test('authorized discard only removes the exact service-owned archive',async t=>{
 const f=await fixture(t),id=await f.save();
 await assert.rejects(f.vault.discard(id,'9999'),/INSUFFICIENT_SCOPE/);
 assert.equal((await f.vault.describe(id,owner)).sha256,sha256);
 await f.vault.discard(id,owner);
 await assert.rejects(f.vault.describe(id,owner),{code:'ENOENT'});
});
