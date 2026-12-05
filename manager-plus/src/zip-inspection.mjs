import yauzl from 'yauzl';
import {GateError, need} from './security.mjs';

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
