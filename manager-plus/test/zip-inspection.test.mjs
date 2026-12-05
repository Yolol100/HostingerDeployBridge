import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectZipDirectory} from '../src/zip-inspection.mjs';
import {ScopedStorage} from '../src/core.mjs';
import {handler, TOOLS} from '../src/server.mjs';
import {sha} from '../src/security.mjs';

const fixtures={"safe": "UEsDBBQAAAAIAHorhl0AAAAAAgAAAAAAAAAHAAAAZm9sZGVyLwMAUEsDBBQAAAAIAHorhl2InE//HwAAAB0AAAAQAAAAZm9sZGVyL3Byb2JlLnR4dPPILy7JzEtX8E3MS0xPLVIIyCktVojyDFAoSS0uAQBQSwECFAMUAAAACAB6K4ZdAAAAAAIAAAAAAAAABwAAAAAAAAAAABAA/UEAAAAAZm9sZGVyL1BLAQIUAxQAAAAIAHorhl2InE//HwAAAB0AAAAQAAAAAAAAAAAAAACAAScAAABmb2xkZXIvcHJvYmUudHh0UEsFBgAAAAACAAIAcwAAAHQAAAAAAA==", "empty": "UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==", "duplicate": "UEsDBBQAAAAIAHorhl1DvrfoAwAAAAEAAAAJAAAAcHJvYmUudHh0SwQAUEsDBBQAAAAIAHorhl35775xAwAAAAEAAAAJAAAAUFJPQkUuVFhUSwIAUEsBAhQDFAAAAAgAeiuGXUO+t+gDAAAAAQAAAAkAAAAAAAAAAAAAAIABAAAAAHByb2JlLnR4dFBLAQIUAxQAAAAIAHorhl35775xAwAAAAEAAAAJAAAAAAAAAAAAAACAASoAAABQUk9CRS5UWFRQSwUGAAAAAAIAAgBuAAAAVAAAAAAA", "collision": "UEsDBBQAAAAIAHorhl1DvrfoAwAAAAEAAAAGAAAAZm9sZGVySwQAUEsDBBQAAAAIAHorhl35775xAwAAAAEAAAAQAAAAZm9sZGVyL3Byb2JlLnR4dEsCAFBLAQIUAxQAAAAIAHorhl1DvrfoAwAAAAEAAAAGAAAAAAAAAAAAAACAAQAAAABmb2xkZXJQSwECFAMUAAAACAB6K4Zd+e++cQMAAAABAAAAEAAAAAAAAAAAAAAAgAEnAAAAZm9sZGVyL3Byb2JlLnR4dFBLBQYAAAAAAgACAHIAAABYAAAAAAA=", "link": "UEsDBBQAAAAAAAAAIQAlFvfgCAAAAAgAAAAJAAAAYWxpYXMudHh0ZmlsZS50eHRQSwECFAMUAAAAAAAAACEAJRb34AgAAAAIAAAACQAAAAAAAAAAAAAA/6EAAAAAYWxpYXMudHh0UEsFBgAAAAABAAEANwAAAC8AAAAAAA=="};
const bytes=name=>Buffer.from(fixtures[name],'base64');
const file={file_id:'file-zip-canary',download_url:'https://test.invalid/zip'};
const actor={scopes:new Set(['hosting:read']),subject:'fixture'};
test('ZIP directory-only inspection never reads or returns entry data',async()=>{
  const z=await inspectZipDirectory(bytes('safe'));
  assert.deepEqual(z,{status:'ZIP_DIRECTORY_INSPECTED',entries:2,files:1,directories:1,declared_uncompressed_bytes:29,entry_data_verified:false,extraction_performed:false});
  assert.equal((await inspectZipDirectory(bytes('empty'))).entries,0);
});
test('archive directory refuses ambiguous paths, unsupported entries and corrupted ZIP input',async()=>{
  for(const [name,code] of [['duplicate','ZIP_DUPLICATE_ENTRY'],['collision','ZIP_ENTRY_COLLISION'],['link','ZIP_ENTRY_NOT_REGULAR']])
    await assert.rejects(inspectZipDirectory(bytes(name)),{code});
  await assert.rejects(inspectZipDirectory(bytes('safe').subarray(0,50)),{code:'ZIP_DIRECTORY_INVALID'});
  await assert.rejects(inspectZipDirectory(Buffer.from('plain text')), {code:'ZIP_INPUT_SIZE_INVALID'});
});
test('existing file-only app also receives ZIP metadata without adding writes',async()=>{
  const zip=bytes('safe');
  const storage=new ScopedStorage({downloadHosts:['test.invalid'],download:async()=>zip});
  const invoke=handler({storage});
  const base=await invoke('inspect_attachment',{file},actor);
  assert.equal(base.sha256,sha(zip)); assert.equal(base.archive.entries,2); assert.equal(base.website_changed,false);
  assert.equal((await invoke('inspect_attachment',{file,inspect_zip:false},actor)).archive,undefined);
  const report=await invoke('inspect_attachment',{file,inspect_zip:true},actor);
  assert.equal(report.archive.entries,2);assert.equal(report.archive.extraction_performed,false);assert.equal(report.website_changed,false);
  await assert.rejects(invoke('inspect_attachment',{file,inspect_zip:'true'},actor),{code:'INVALID_ZIP_INSPECTION_OPTION'});
  const tool=TOOLS.find(t=>t.name==='inspect_attachment');
  assert.equal(tool.annotations.readOnlyHint,true);
  assert.deepEqual(tool._meta['openai/fileParams'],['file']);
});

test('non-ZIP attachments retain their exact receipt; rejected auto ZIP still returns the hash',async()=>{
  for(const data of [Buffer.from('body { color: navy; }'),bytes('duplicate')]){
    const storage=new ScopedStorage({downloadHosts:['test.invalid'],download:async()=>data});
    const output=await handler({storage})('inspect_attachment',{file},actor);
    assert.equal(output.sha256,sha(data));
    assert.equal(output.website_changed,false);
    if(data.equals(bytes('duplicate'))){
      assert.equal(output.archive.status,'ZIP_DIRECTORY_NOT_INSPECTED');
      assert.equal(output.archive.reason,'ZIP_DUPLICATE_ENTRY');
      assert.equal(output.archive.extraction_performed,false);
    }else assert.equal(output.archive,undefined);
  }
});
