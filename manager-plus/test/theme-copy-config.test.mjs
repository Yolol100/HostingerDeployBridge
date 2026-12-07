import test from 'node:test';
import assert from 'node:assert/strict';
import {configureThemeCopyProfiles,createThemeCopyReaders} from '../src/theme-copy-config.mjs';
import {stagingPolicies} from '../src/core.mjs';
import {CONFIGURED_THEME_COPY_PATH as target} from '../src/sftp-stage-storage.mjs';
import {handler} from '../src/server.mjs';
import {sha} from '../src/security.mjs';

const data=Buffer.alloc(89434,32),hash=sha(data);
function setup(){
 const bindings=new Map(), sites=[], rows=[];
 for(let i=1;i<=7;i++){
  const parent='example-'+i+'.com',site='preview.'+parent,account='u'+(100+i),root='/home/'+account+'/domains/'+parent+'/public_html/preview-'+i;
  bindings.set(site,{site,parent,account,root,order:i});sites.push(site);
  rows.push({site,parent,root,prefixes:['hmp-file-lifecycle'],allowCreate:true,allowCache:false});
 }
 const cfg={enabled:true,bindings,policies:stagingPolicies(rows),fixtureOnlySites:new Set(sites),legacySite:'test.vroomrijscholen.nl'};
 const profiles=sites.map((site,i)=>({site,theme:'theme-'+i,source_sha256:hash}));
 return {cfg,profiles,sites};
}
test('profiles are opt-in and bound to seven existing roots and one file each',async()=>{
 const {cfg,profiles,sites}=setup();
 assert.equal(configureThemeCopyProfiles([],{...cfg,enabled:false}).size,0);
 assert.equal(configureThemeCopyProfiles(profiles,{...cfg,enabled:false}).size,0);
 for(const malformed of [[{...profiles[0],theme:'../theme'}],[{...profiles[0],site:'example-1.com'}],
   [{...profiles[0],site:'preview.other.com'}],[profiles[0],profiles[0]]]){
  assert.throws(()=>configureThemeCopyProfiles(malformed,cfg),{code:'INVALID_THEME_COPY_PROFILE'});
 }
 const profileMap=configureThemeCopyProfiles(profiles,cfg);
 assert.equal(profileMap.size,7);
 const provider={resolve:async key=>{const b=cfg.bindings.get(key);const parentRoot=b.root.slice(0,b.root.lastIndexOf('/'));
  return {...b,domain:key,parentRoot,relativeRoot:b.root.slice(parentRoot.length+1),type:'wordpress'};}};
 const readers=createThemeCopyReaders(profileMap,{provider,transport:{}});
 for(const [site,x] of readers){
  assert.equal((await x.reader.scope(site,x.reader.pin.path)).site.domain,site);
  await assert.rejects(x.reader.scope(site,'wp-config.php'),{code:'EXACT_THEME_CSS_SCOPE'});
  await assert.rejects(x.reader.scope(sites.find(s=>s!==site),x.reader.pin.path),{code:'EXACT_THEME_CSS_SCOPE'});
 }
 provider.resolve=async key=>({...cfg.bindings.get(key),domain:key,parentRoot:cfg.bindings.get(key).root.split('/preview-')[0],
   relativeRoot:'preview-1',type:'wordpress',order:99});
 const one=readers.get(sites[0]).reader;
 await assert.rejects(one.scope(sites[0],one.pin.path),{code:'EXACT_THEME_CSS_SCOPE'});
});

test('router checks owner, exact copy and original hash; cannot edit the active stylesheet',async()=>{
 const {sites}=setup(),site=sites[0],source='wp-content/themes/theme-0/style.css';
 const actor={subject:'owner',scopes:new Set(['hosting:read','hosting:stage'])};
 const prep=[],reads=[];
 const reader={pin:{path:source},scope:async(s,f)=>{assert.deepEqual([s,f],[site,source]);},
   readVerifiedSource:async(s,f,h)=>{assert.deepEqual([s,f,h],[site,source,hash]);return data;},
   readSegment:async args=>{reads.push(args);return 'segment';}};
 const configuredThemeCopies=new Map([[site,{reader,sourceSha256:hash}]]);
 const store={target:(s,f)=>s===site&&f===target,isConfiguredThemeCopy:(s,f)=>s===site&&f===target,prepare:async(...a)=>{prep.push(a);return 'plan';}};
 const run=handler({configuredThemeCopies,sftpStage:store,exactThemeCssOwner:'owner'});
 const name='prepare_staging_theme_copy', base={site,path:target,operation:'create',source_sha256:hash};
 await assert.rejects(run(name,{...base,path:source},actor),{code:'CONFIGURED_THEME_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(name,base,{...actor,subject:'other'}),{code:'CONFIGURED_THEME_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(name,{...base,site:sites[1]},actor),{code:'CONFIGURED_THEME_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run(name,{...base,source_sha256:'a'.repeat(64)},actor),{code:'CONFIGURED_THEME_COPY_NOT_AUTHORIZED'});
 await assert.rejects(run('prepare_sftp_stage_text',{site,path:target,operation:'create',text:'arbitrary'},actor),{code:'CONFIGURED_THEME_COPY_NOT_AUTHORIZED'});
 assert.equal(prep.length,0);
 assert.equal(await run(name,base,actor),'plan');
 assert.deepEqual(prep[0],['owner',site,target,'create',data,null,{requireExistingDirectory:true}]);
 assert.equal(await run(name,{...base,operation:'replace'},actor),'plan');
 assert.equal(prep[1][4].length,89473);
 assert.equal(prep[1][5],hash);
 assert.equal(await run('read_staging_theme_css_segment',{site,path:source,offset:0},actor),'segment');
 assert.equal(reads[0].expected_sha256,hash);
 await assert.rejects(run('read_staging_theme_css_segment',{site,path:source,offset:8192},actor),{code:'BASELINE_DIGEST_MISMATCH'});
});
