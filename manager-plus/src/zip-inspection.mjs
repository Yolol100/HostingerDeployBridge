import yauzl from 'yauzl';
import {GateError, need, sha} from './security.mjs';

const MAX_ENTRIES=128;
const MAX_ARCHIVE=8*1024*1024;
const MAX_DECLARED=32*1024*1024;
const parseOpts={lazyEntries:true,decodeStrings:true,validateEntrySizes:true,strictFileNames:true};

export const hasZipSignature=data=>Buffer.isBuffer(data)&&data.length>=4&&
 [0x04034b50,0x06054b50].includes(data.readUInt32LE(0));

// This is inventory only: no entry bodies, extracted files, previews, or paths
// leave the parser. Do not reuse this receipt as authorization to extract.
export async function inspectZipDirectory(data){
 need(Buffer.isBuffer(data)&&data.length>=22&&data.length<=MAX_ARCHIVE,'ZIP_INPUT_SIZE_INVALID');
 need(hasZipSignature(data),'ZIP_FORMAT_NOT_SUPPORTED');
 const z=await new Promise((resolve,reject)=>yauzl.fromBuffer(data,parseOpts,(e,z)=>e?reject(new GateError('ZIP_DIRECTORY_INVALID')):resolve(z)));
 try{
  need(Number.isSafeInteger(z.entryCount)&&z.entryCount<=MAX_ENTRIES,'ZIP_TOO_MANY_ENTRIES');
  return await new Promise((resolve,reject)=>{
   const seen=new Map();
   let files=0, directories=0, total=0;
   z.once('error',()=>reject(new GateError('ZIP_DIRECTORY_INVALID')));
   z.on('entry',entry=>{
    try{
     const directory=entry.fileName.endsWith('/');
     const name=directory?entry.fileName.slice(0,-1):entry.fileName;
     const parts=name.split('/');
     need(name.length>0&&name.length<=240&&parts.length<=12&&parts.every(p=>/^[A-Za-z0-9_-][A-Za-z0-9_. -]{0,63}$/.test(p)&&!/[. ]$/.test(p)&&!/^(aux|nul|prn|con|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p)),'ZIP_ENTRY_NAME_NOT_SUPPORTED');
     const normalized=name.toLowerCase();
     need(!seen.has(normalized),'ZIP_DUPLICATE_ENTRY');
     seen.set(normalized,directory);
     const unixType=(entry.externalFileAttributes>>>16)&0xf000;
     need(unixType===0||unixType===(directory?0x4000:0x8000),'ZIP_ENTRY_NOT_REGULAR');
     need((entry.generalPurposeBitFlag&0x41)===0&&[0,8].includes(entry.compressionMethod),'ZIP_ENTRY_ENCODING_NOT_SUPPORTED');
     need(Number.isSafeInteger(entry.uncompressedSize)&&entry.uncompressedSize>=0&&(!directory||entry.uncompressedSize===0),'ZIP_ENTRY_SIZE_INVALID');
     total+=entry.uncompressedSize;
     need(total<=MAX_DECLARED,'ZIP_DECLARED_SIZE_LIMIT');
     if(directory)directories++;else files++;
     z.readEntry();
    }catch(e){reject(e instanceof GateError?e:new GateError('ZIP_DIRECTORY_INVALID'));}
   });
   z.once('end',()=>{
    try {
     need(files+directories===z.entryCount,'ZIP_DIRECTORY_INVALID');
     for(const name of seen.keys()){
      const parts=name.split('/');
      for(let i=1;i<parts.length;i++)need(seen.get(parts.slice(0,i).join('/'))!==false,'ZIP_ENTRY_COLLISION');
     }
     resolve({status:'ZIP_DIRECTORY_INSPECTED',entries:files+directories,files,directories,declared_uncompressed_bytes:total,entry_data_verified:false,extraction_performed:false});
    }catch(e){reject(e);}
   });
   z.readEntry();
  });
 }finally{z.close();}
}

// Bounded, fixed synthetic extraction control. No names or payload from callers
// can choose a destination. No extracted bytes are written to disk.
export const ZIP_CANARY_BYTES=148;
export const ZIP_CANARY_SHA='c7194116e2daacd14f22ee2931174a0627909640f780c4d5b64858f7d9e6719f';
export const ZIP_CANARY_CONTENT_SHA='dae3a2a1cffd3e001453ee8f77fd969382f0f5b6e5753b90ccc2cfdd6faccb54';
export async function extractZipCanary(data){
 need(Buffer.isBuffer(data)&&data.length===ZIP_CANARY_BYTES&&sha(data)===ZIP_CANARY_SHA,'ZIP_CANARY_ARCHIVE_MISMATCH');
 let zip;
 try{
  zip=await new Promise((resolve,reject)=>yauzl.fromBuffer(data,{...parseOpts,autoClose:false},(e,value)=>e?reject(e):resolve(value)));
  need(zip.entryCount===1,'ZIP_CANARY_LAYOUT_INVALID');
  const entry=await new Promise((resolve,reject)=>{
   zip.once('error',reject);zip.once('entry',resolve);zip.once('end',()=>reject(new GateError('ZIP_CANARY_LAYOUT_INVALID')));zip.readEntry();
  });
  need(entry.fileName==='probe.css'&&entry.compressionMethod===0&&entry.generalPurposeBitFlag===0&&entry.uncompressedSize===32&&entry.compressedSize===32&&entry.crc32===0x62e69a8e&&((entry.externalFileAttributes>>>16)&0xf000)===0x8000,'ZIP_CANARY_LAYOUT_INVALID');
  const stream=await new Promise((resolve,reject)=>zip.openReadStream(entry,(e,s)=>e?reject(e):resolve(s)));
  const chunks=[];let size=0;
  for await(const c of stream){size+=c.length;need(size<=32,'ZIP_CANARY_ENTRY_SIZE_INVALID');chunks.push(c);}
  need(size===32&&sha(Buffer.concat(chunks))===ZIP_CANARY_CONTENT_SHA,'ZIP_CANARY_ENTRY_MISMATCH');
  return {status:'ZIP_CANARY_EXTRACTED_IN_MEMORY', archive_sha256:ZIP_CANARY_SHA, entry:'probe.css', entry_size_bytes:size,
   entry_sha256:ZIP_CANARY_CONTENT_SHA,entry_data_verified:true,extraction_performed:true,website_changed:false};
 }catch(e){throw e instanceof GateError?e:new GateError('ZIP_CANARY_EXTRACTION_FAILED');}
 finally{zip?.close();}
}
