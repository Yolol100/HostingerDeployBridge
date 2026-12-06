import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createPrivateThemeVault} from '../src/private-theme-vault.mjs';

const bytes=Buffer.from('504b0506000000000000000000000000000000000000','hex');
const owner='12345',sha256=createHash('sha256').update(bytes).digest('hex');
async function fixture(t){
 const dir=await fs.mkdtemp(path.join(tmpdir(),'hmp-vault-test-'));
 t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const archive=path.join(dir,'verified.zip');await fs.writeFile(archive,bytes,{mode:0o600});
 let clock=1000;
 const vault=createPrivateThemeVault({root:dir,owner,now:()=>clock});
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
