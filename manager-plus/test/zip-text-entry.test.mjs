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

test('ZIP staging accepts only exact site, member and two hashes, and prepares a private create plan without output bytes',async()=>{
 const zip=Buffer.from('UEsDBBQAAAAAAAAAhl1chFvkHgAAAB4AAAAJAAAAcHJvYmUuY3NzLyogSE1QIFpJUCBzdGFnaW5nIGZpeHR1cmUgKi8KUEsBAhQDFAAAAAAAAACGXVyEW+QeAAAAHgAAAAkAAAAAAAAAAAAAAIABAAAAAHByb2JlLmNzc1BLBQYAAAAAAQABADcAAABFAAAAAAA=','base64'),bytes=Buffer.from('/* HMP ZIP staging fixture */\n');
 let prepared=0,read=0;
 const site='test.concept-webactueel-4.com',path='hmp-file-lifecycle/probe.css';
 const storage=new ScopedStorage({downloadHosts:['fixtures.test'],download:async()=>{read++;return zip;}});
 const sftpStage={target:()=>true,scope:async()=>({site:{relativeRoot:'test',parent:'concept-webactueel-4.com'}}),prepare:async(...args)=>{
  prepared++;
  assert.deepEqual(args,['owner',site,path,'create',bytes,null,{requireExistingDirectory:true,sourceArchiveSha256:sha(zip)}]);
  return {status:'PLAN_PREPARED_NO_WEBSITE_WRITE',after_sha256:sha(bytes)};
 }};
 const name='prepare_concept4_staging_zip_css';
 const args={site,path,file:{file_id:'fixture',download_url:'https://fixtures.test/zip'},archive_sha256:sha(zip),entry_sha256:sha(bytes)};
 const writer={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 const readOnly={subject:'owner',scopes:new Set(['hosting:read'])};
 await assert.rejects(handler({storage,sftpStage})(name,args,writer),{code:'ZIP_STAGING_NOT_ENABLED'});
 const call=handler({storage,sftpStage,zipStageEnabled:true});
 await assert.rejects(call(name,args,readOnly),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(call(name,{...args,site:'concept-webactueel-4.com'},writer),{code:'ZIP_STAGING_TARGET_NOT_AUTHORIZED'});
 await assert.rejects(call(name,{...args,path:'hmp-file-lifecycle/other.css'},writer),{code:'ZIP_STAGING_TARGET_NOT_AUTHORIZED'});
 await assert.rejects(call(name,{...args,operation:'replace'},writer),{code:'INVALID_ARGUMENTS'});
 assert.equal(read,0);
 await assert.rejects(call(name,{...args,archive_sha256:'0'.repeat(64)},writer),{code:'ZIP_STAGING_DIGEST_MISMATCH'});
 await assert.rejects(call(name,{...args,entry_sha256:'0'.repeat(64)},writer),{code:'ZIP_STAGING_DIGEST_MISMATCH'});
 assert.equal(prepared,0);
 const out=await call(name,args,writer);
 assert.deepEqual(out,{status:'PLAN_PREPARED_NO_WEBSITE_WRITE',after_sha256:sha(bytes),member:'probe.css',archive_sha256:sha(zip),website_changed:false});
 assert.equal(prepared,1);
});
