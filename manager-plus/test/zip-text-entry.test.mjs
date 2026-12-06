import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectExtractedZipText} from '../src/zip-inspection.mjs';
import {ScopedStorage} from '../src/core.mjs';
import {sha} from '../src/security.mjs';
import {handler} from '../src/server.mjs';
const css=Buffer.from('UEsDBBQAAAAIAAAAIVqiazQWFAAAABIAAAALAAAAZHJhZnQtYS5jc3PTS0nNza9Ozs/JL7IqSU3MqeUCAFBLAQIUAxQAAAAIAAAAIVqiazQWFAAAABIAAAALAAAAAAAAAAAAAACkgQAAAABkcmFmdC1hLmNzc1BLBQYAAAAAAQABADkAAAA9AAAAAAA=','base64'),txt=Buffer.from('UEsDBBQAAAAAAAAAIVq9HyWqHAAAABwAAAALAAAAZHJhZnQtYi50eHRTdGFnaW5nIHByZXZpZXcgcGxhaW4gdGV4dC4KUEsBAhQDFAAAAAAAAAAhWr0fJaocAAAAHAAAAAsAAAAAAAAAAAAAAKSBAAAAAGRyYWZ0LWIudHh0UEsFBgAAAAABAAEAOQAAAEUAAAAAAA==','base64');
test('verified decompression accepts different ordinary native single-member TXT/CSS files',async()=>{
 for(const [archive,name,content] of [[css,'draft-a.css','.demo{color:teal}\n'],[txt,'draft-b.txt','Staging preview plain text.\n']]){
  const result=await inspectExtractedZipText(archive,name);
  assert.equal(result.status,'ZIP_TEXT_ENTRY_VERIFIED_IN_MEMORY');
  assert.equal(result.entry_sha256,sha(Buffer.from(content)));
  assert.equal(result.entry_size_bytes,Buffer.byteLength(content));
  assert.equal(result.archive_sha256,sha(archive));assert.equal(result.website_changed,false);assert.ok(!('content' in result));
 }
});
test('wrong name, unsupported selected type, oversized input or corrupt body never expose output',async()=>{
 await assert.rejects(inspectExtractedZipText(css,'other.css'),{code:'ZIP_TEXT_ENTRY_NOT_ALLOWED'});
 await assert.rejects(inspectExtractedZipText(css,'draft.php'),{code:'ZIP_TEXT_MEMBER_NOT_ALLOWED'});
 await assert.rejects(inspectExtractedZipText(Buffer.alloc(262145),'draft-a.css'),{code:'ZIP_INPUT_SIZE_INVALID'});
 const corrupt=Buffer.from(txt);corrupt[45]^=1;
 await assert.rejects(inspectExtractedZipText(corrupt,'draft-b.txt'),{code:'ZIP_TEXT_CRC_OR_SIZE_MISMATCH'});
});
test('default-off and native attachment allowlist with no website arguments',async()=>{
 let reads=0;
 const storage=new ScopedStorage({downloadHosts:['fixtures.test'],download:async(u,o)=>{reads++;assert.deepEqual(o,{hosts:['fixtures.test'],limit:262144,statuses:[200]});assert.equal(u,'https://fixtures.test/fixed');return css;}});
 const name='inspect_zip_text_entry',args={file:{file_id:'synthetic',download_url:'https://fixtures.test/fixed'},member:'draft-a.css'};
 const actor={subject:'owner',scopes:new Set(['hosting:read'])};
 await assert.rejects(handler({storage})(name,args,actor),{code:'ZIP_TEXT_NOT_ENABLED'});
 const call=handler({storage,zipTextEnabled:true});
 await assert.rejects(call(name,{...args,site:'production.test'},actor),{code:'INVALID_ARGUMENTS'});
 await assert.rejects(call(name,{...args,member:'draft.php'},actor),{code:'ZIP_TEXT_MEMBER_NOT_ALLOWED'});
 assert.equal(reads,0);
 assert.equal((await call(name,args,actor)).website_changed,false);assert.equal(reads,1);
});
