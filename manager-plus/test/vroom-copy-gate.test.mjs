import test from 'node:test';
import assert from 'node:assert/strict';
import {handler} from '../src/server.mjs';
import {VROOM_COPY_SITE as site,VROOM_COPY_PATH as path} from '../src/sftp-stage-storage.mjs';
import {sha} from '../src/security.mjs';

test('Vroom copy plan is owner-bound, fixed-path and generated from verified source only',async()=>{
 const action='prepare_vroom_staging_style_copy',source='wp-content/themes/vroom-wordpress-theme/style.css';
 const payload=Buffer.alloc(89434,32),source_sha256=sha(payload);
 const args={site,path,operation:'create',source_sha256};
 const actor={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 const writes=[];
 const exactThemeCss={pin:{path:source},readVerifiedSource:async (...x)=>{assert.deepEqual(x,[site,source,source_sha256]);return payload;}};
 const sftpStage={target:(s,p)=>s===site&&p===path,isVroomCopy:(s,p)=>s===site&&p===path,prepare:async(...x)=>{writes.push(x);return 'plan';}};
 const run=handler({sftpStage,exactThemeCss,exactThemeCssOwner:'owner'});
 await assert.rejects(handler({})(action,args,actor),{code:'VROOM_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(action,{...args,path:source},actor),{code:'VROOM_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(action,args,{...actor,subject:'other'}),{code:'VROOM_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(action,args,{...actor,scopes:new Set(['hosting:read'])}),{code:'INSUFFICIENT_SCOPE'});
 await assert.rejects(run('prepare_sftp_stage_text',{site,path,text:'arbitrary',operation:'create'},actor),{code:'VROOM_COPY_NOT_AUTHORIZED'});
 assert.equal(writes.length,0);
 assert.equal(await run(action,args,actor),'plan');
 assert.deepEqual(writes[0],['owner',site,path,'create',payload,null,{requireExistingDirectory:true}]);
 assert.equal(await run(action,{...args,operation:'replace'},actor),'plan');
 assert.ok(writes[1][4].subarray(0,payload.length).equals(payload));
 assert.equal(writes[1][5],source_sha256);
});
