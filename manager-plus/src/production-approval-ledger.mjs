import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {GateError,need,obj} from './security.mjs';

const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
async function syncDirectory(dir){
  const handle=await fs.open(dir,FC.O_RDONLY|FC.O_DIRECTORY|FC.O_NOFOLLOW);
  try{await handle.sync()}finally{await handle.close()}
}

// Backed by the existing production storage's verified private state directory.
// Every replica must use the same durable filesystem. This implementation does
// not prove that Hostinger mounts that filesystem or provides an exclusive lease.
export function createDurableApprovalLedger({storage,namespace='approval',maxRecords=4096,now=()=>Math.floor(Date.now()/1000)}){
  need(storage&&typeof storage.privateState==='function'&&typeof storage.stateDir==='string'&&path.isAbsolute(storage.stateDir)&&Number.isSafeInteger(maxRecords)&&maxRecords>=1&&maxRecords<=100000,'INVALID_APPROVAL_LEDGER_CONFIG');
  need(['approval','transport','official'].includes(namespace),'INVALID_APPROVAL_LEDGER_NAMESPACE');
  const root=storage.stateDir,dir=path.join(root,{approval:'production-approvals',transport:'production-transport-receipts',official:'official-operation-plans'}[namespace]);
  return async function consume(record){
    obj(record,['id','expiresAt','receiptSha256']);
    const t=now();
    need(typeof record.id==='string'&&UUID.test(record.id)&&typeof record.receiptSha256==='string'&&HASH.test(record.receiptSha256)&&Number.isSafeInteger(t)&&Number.isSafeInteger(record.expiresAt)&&record.expiresAt>t&&record.expiresAt<=t+125,'INVALID_APPROVAL_LEDGER_RECORD');
    need(storage.stateDir===root&&typeof process.getuid==='function'&&process.getuid()!==0,'APPROVAL_LEDGER_PRIVATE_RUNTIME_REQUIRED');
    const state=await storage.privateState();
    try{await fs.mkdir(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}
    const stat=await fs.lstat(dir);
    need(stat.isDirectory()&&!stat.isSymbolicLink()&&stat.uid===process.getuid()&&(stat.mode&0o077)===0&&stat.dev===state.dev&&await fs.realpath(dir)===dir,'UNSAFE_APPROVAL_LEDGER');
    await syncDirectory(root);
    const entries=await fs.readdir(dir);
    need(entries.every(name=>UUID.test(name)),'UNEXPECTED_APPROVAL_LEDGER_ENTRY');
    if(entries.includes(record.id))return false;
    need(entries.length<maxRecords,'APPROVAL_LEDGER_CAPACITY_REQUIRES_REVIEW');
    const target=path.join(dir,record.id);let h;
    try{h=await fs.open(target,FC.O_WRONLY|FC.O_CREAT|FC.O_EXCL|FC.O_NOFOLLOW,0o600)}
    catch(e){if(e.code==='EEXIST')return false;throw e}
    try{
      const current=await h.stat();
      need(current.isFile()&&current.uid===process.getuid()&&current.nlink===1&&(current.mode&0o077)===0&&current.dev===state.dev,'UNSAFE_APPROVAL_LEDGER_RECORD');
      await h.writeFile(JSON.stringify({schema:1,id:record.id,expires_at:record.expiresAt,receipt_sha256:record.receiptSha256}));
      await h.sync();
    }catch{
      // Never unlink a partially written receipt: its existence is a tombstone.
      // A failed or uncertain write must not permit an authorized action.
      throw new GateError('APPROVAL_LEDGER_WRITE_UNCERTAIN');
    }finally{await h.close()}
    await syncDirectory(dir);
    // Never report success if the approval expired during durable persistence.
    return record.expiresAt>now();
  };
}
