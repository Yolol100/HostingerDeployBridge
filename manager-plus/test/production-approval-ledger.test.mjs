import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {createDurableApprovalLedger} from '../src/production-approval-ledger.mjs';
import {ScopedStorage} from '../src/core.mjs';
import {GateError} from '../src/security.mjs';

const now=100000;
const record=()=>({id:randomUUID(),expiresAt:now+60,receiptSha256:'a'.repeat(64)});
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
async function fixture(t){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hmp-ledger-fixture-'));
 t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const stateDir=path.join(dir,'private-state');await fs.mkdir(stateDir,{mode:0o700});
 const storage=new ScopedStorage({provider:{},policies:new Map(),stateDir,enabled:true});
 return {dir,stateDir,storage,ledgerDir:path.join(stateDir,'production-approvals')};
}
test('persistent approval ledger rejects replay across independent instances and stores only a receipt digest',async t=>{
 const f=await fixture(t),r=record();
 const a=createDurableApprovalLedger({storage:f.storage,now:()=>now});
 const b=createDurableApprovalLedger({storage:f.storage,now:()=>now});
 assert.equal(await a(r),true);assert.equal(await b(r),false);
 const target=path.join(f.ledgerDir,r.id);
 assert.equal((await fs.stat(target)).mode&0o777,0o600);
 assert.deepEqual(JSON.parse(await fs.readFile(target,'utf8')),{schema:1,id:r.id,expires_at:r.expiresAt,receipt_sha256:r.receiptSha256});
});
test('atomic exclusive creation accepts a concurrent receipt only once',async t=>{
 const f=await fixture(t),r=record();
 const calls=Array.from({length:12},()=>createDurableApprovalLedger({storage:f.storage,now:()=>now})(r));
 const results=await Promise.all(calls);assert.equal(results.filter(Boolean).length,1);
 assert.equal((await fs.readdir(f.ledgerDir)).length,1);
});
test('ledger refuses unsafe state, symlinks, path injection and expired records',async t=>{
 const f=await fixture(t),ledger=createDurableApprovalLedger({storage:f.storage,now:()=>now});
 await denied(ledger({...record(),id:'../outside'}),'INVALID_APPROVAL_LEDGER_RECORD');
 await denied(ledger({...record(),expiresAt:now}),'INVALID_APPROVAL_LEDGER_RECORD');
 await fs.mkdir(path.join(f.dir,'other'),{mode:0o700});await fs.symlink(path.join(f.dir,'other'),f.ledgerDir);
 await denied(ledger(record()),'UNSAFE_APPROVAL_LEDGER');
 assert.equal((await fs.readdir(path.join(f.dir,'other'))).length,0);
});
test('ledger fails closed at capacity and preserves uncertain tombstones',async t=>{
 const f=await fixture(t),a=createDurableApprovalLedger({storage:f.storage,now:()=>now,maxRecords:1});
 const r=record();await fs.mkdir(f.ledgerDir,{mode:0o700});
 await fs.writeFile(path.join(f.ledgerDir,r.id),'',{mode:0o600});
 assert.equal(await a(r),false);
 await denied(a(record()),'APPROVAL_LEDGER_CAPACITY_REQUIRES_REVIEW');
 assert.equal((await fs.readdir(f.ledgerDir)).length,1);
});
