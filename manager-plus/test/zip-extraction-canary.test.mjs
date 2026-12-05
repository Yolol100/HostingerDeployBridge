import test from 'node:test';
import assert from 'node:assert/strict';
import {extractZipCanary,ZIP_CANARY_SHA,ZIP_CANARY_CONTENT_SHA} from '../src/zip-inspection.mjs';
import {ScopedStorage} from '../src/core.mjs';
import {handler,TOOLS,ZIP_CANARY_TOOL} from '../src/server.mjs';
const zip=Buffer.from('UEsDBBQAAAAAAAAAIVCOmuZiIAAAACAAAAAJAAAAcHJvYmUuY3NzLyogSE1QIFpJUCBleHRyYWN0IGNhbmFyeSB2MSAqLwpQSwECFAMUAAAAAAAAACFQjprmYiAAAAAgAAAACQAAAAAAAAAAAAAAgIEAAAAAcHJvYmUuY3NzUEsFBgAAAAABAAEANwAAAEcAAAAAAA==','base64');
const file={file_id:'synthetic-fixture',download_url:'https://fixture.example/fixed'};
test('pinned ZIP is really opened and exact output bytes are verified',async()=>{
 const result=await extractZipCanary(zip);
 assert.deepEqual(result,{status:'ZIP_CANARY_EXTRACTED_IN_MEMORY',archive_sha256:ZIP_CANARY_SHA,entry:'probe.css',entry_size_bytes:32,entry_sha256:ZIP_CANARY_CONTENT_SHA,entry_data_verified:true,extraction_performed:true,website_changed:false});
 const other=Buffer.from(zip);other[45]^=1;
 await assert.rejects(extractZipCanary(other),{code:'ZIP_CANARY_ARCHIVE_MISMATCH'});
 await assert.rejects(extractZipCanary(Buffer.alloc(149)),{code:'ZIP_CANARY_ARCHIVE_MISMATCH'});
});
test('explicit opt-in and attachment authorization required; no file or website writes',async()=>{
 let calls=0;
 const storage=new ScopedStorage({downloadHosts:['fixture.example'],download:async(url,opts)=>{
  calls++;assert.equal(url,file.download_url);assert.deepEqual(opts,{hosts:['fixture.example'],limit:148,statuses:[200]});return zip;
 }});
 const tool=TOOLS.find(t=>t.name===ZIP_CANARY_TOOL);
 assert.deepEqual(tool._meta['openai/fileParams'],['file']);assert.equal(tool.annotations.readOnlyHint,true);
 const actor={subject:'owner',scopes:new Set(['hosting:read'])};
 await assert.rejects(handler({storage})(ZIP_CANARY_TOOL,{file},actor),{code:'ZIP_CANARY_NOT_ENABLED'});
 const call=handler({storage,zipCanaryEnabled:true});
 await assert.rejects(call(ZIP_CANARY_TOOL,{file,site:'anything.test'},actor),{code:'INVALID_ARGUMENTS'});
 await assert.rejects(call(ZIP_CANARY_TOOL,{file:{...file,file_id:''}},actor),{code:'INVALID_FILE_REFERENCE'});
 assert.equal(calls,0);
 const r=await call(ZIP_CANARY_TOOL,{file},actor);
 assert.equal(calls,1);assert.equal(r.website_changed,false);assert.ok(!JSON.stringify(r).includes(file.download_url));
});
