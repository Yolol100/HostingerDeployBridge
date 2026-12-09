import {createAuthenticatedDownloadProbe,SAVE_PROBE_NAME,STAGING_SAVE_NAME,PACKAGE_SAVE_NAME,SAVE_PREFIX,SAVE_STATE_PREFIX} from './authenticated-download-probe.mjs';
import http from 'node:http';
import {createApprovedThemeCssWriter,EXACT_CSS_WRITE_ACTIONS} from './exact-theme-css-write.mjs';
import {createStagingWordPressFiles,WP_FILE_TOOLS} from './staging-wordpress-files.mjs';
import {cacheSequence} from './cache-plan.mjs';
import {pathToFileURL} from 'node:url';
import {need,GateError,obj,domain,relative,filePath,createVerifier,safeUrl,sha} from './security.mjs';
import {HostingerProvider,ActiveReadProvider} from './provider.mjs';
import {ScopedStorage,stagingPolicies} from './core.mjs';
import {BRIDGE_TOOLS} from './bridge-protocol.mjs';
import {createBridgeVerifier} from './bridge-verifier.mjs';
import {createOAuthIssuer,oauthConfig,createDownloadGithubSubjectResolver} from './oauth-issuer.mjs';
import {createSftpReader,sftpConfig,packageSaveSettings,EXTENSION_BASELINE_FILES} from './sftp-read.mjs';
import {SftpStageStorage,ExtensionCommentStorage,ExactStagingThemeCssStorage,StagingMoveStorage,NATIVE_QA_FIXTURE,VROOM_COPY_SITE,VROOM_COPY_PATH} from './sftp-stage-storage.mjs';
import {BINARY_QA_FIXTURE,CONFIGURED_THEME_COPY_PATH} from './sftp-stage-storage.mjs';
import {configureThemeCopyProfiles,createThemeCopyReaders} from './theme-copy-config.mjs';
import {createBinaryDownloadProbe,createStaticCardProbe,STATIC_PROBE_URI,PROBE_NAME,PROBE_URI,PROBE_URI_LEGACY,PROBE_ORIGIN,widgetMeta,LINK_PROBE_NAME,binaryResourceLink,createSyntheticLinkProbe,PRIVATE_PROBE_NAME,privateProbeContent,createPrivateSyntheticProbe} from './binary-download-probe.mjs';
import {CANARY_APPROVAL,CANARY_SITE,CANARY_PLAN,approvedMoveCanary} from './sftp-write-canary.mjs';

export const VERSION='0.3.28';
const VERSIONS=['2025-03-26','2025-06-18','2025-11-25'];
const MODERN_VERSION='2026-07-28';
const MCP_META='io.modelcontextprotocol/';
const RECORD=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const SERVER_INFO=Object.freeze({name:'hostinger-manager-plus',version:VERSION});
const INSTRUCTIONS='Resolve exact authorized sites first. Never use the wrong environment. File uploads are staged privately, then explicitly approved. Provider previews are not backups. No production file writes.';
function decodeMcpName(value){
 if(typeof value!=='string')return undefined;
 if(!value.startsWith('=?base64?')||!value.endsWith('?='))return value;
 const encoded=value.slice(9,-2);
 if(!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))return undefined;
 const bytes=Buffer.from(encoded,'base64');
 if(bytes.toString('base64')!==encoded)return undefined;
 try{return new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return undefined;}
}
const str={type:'string'},site={type:'string',description:'Exact website or staging subdomain returned by inventory.'},rel={type:'string',description:'Explicit path relative to that site, never an account-absolute path.'};
const object=(properties,required=Object.keys(properties))=>({type:'object',properties,required,additionalProperties:false});
const approval=object({plan_id:str,approval_sha256:str,site,path:rel});
// Mirror the ext-apps registerAppTool descriptor, plus ChatGPT's documented alias.
// Keep all three markers bound to the same exact registered resource.
const cardMeta=uri=>({ui:{resourceUri:uri},'ui/resourceUri':uri,'openai/outputTemplate':uri});
const movePaths={site,from_path:rel,to_path:rel};
const moveApproval=object({...movePaths,plan_id:str,approval_sha256:str});
const file=object({download_url:str,file_id:str,mime_type:str,file_name:str},['download_url','file_id']);
function tool(name,title,description,inputSchema,write=false,destructive=false,extra={}){
  const securitySchemes=[{type:'oauth2',scopes:write?['hosting:read','hosting:stage']:['hosting:read']}];
  return {name,title,description,inputSchema,securitySchemes,annotations:{readOnlyHint:!write,destructiveHint:destructive,idempotentHint:!write,openWorldHint:true},_meta:{securitySchemes,...extra}};
}
const SCOPED_MOVE_TOOLS=['prepare_staging_move','apply_staging_move','restore_staging_move'];
const EXTENSION_COMMENT_TOOLS=['prepare_staging_extension_comment','apply_staging_extension_comment','restore_staging_extension_comment'];
const VROOM_COPY_TOOL='prepare_vroom_staging_style_copy';
const CONFIGURED_COPY_TOOL='prepare_staging_theme_copy';
const COPY_MARKER=Buffer.from('\n/* HMP isolated staging copy proof */\n');
const EXACT_THEME_CSS_TOOLS=['read_staging_theme_css_segment'];
export const EXTENSION_BASELINE_TOOL='inspect_staging_extension_file';
const SERVER_CACHE_TEST_SITE='test.concept-webactueel-8.com';
const ROCKET_TEST7_TOOL='clear_test7_wp_rocket_home';
const ROCKET_TEST7_SITE='test7.concept-webactueel-7.com';
const STAGING_SERVER_CACHE_TOOL='clear_concept8_staging_server_cache';
const STAGING_CDN_TOOL='clear_concept4_staging_cdn';
const LAYER_TOOL='clear_site_cache_layer';
const LAYERS=['elementor_css','hostinger_cdn_only','wp_rocket_home'];
const ZIP_TEXT_TOOL='inspect_zip_text_entry', ZIP_STAGE_TOOL='prepare_concept4_staging_zip_css';
export const ZIP_CANARY_TOOL='extract_synthetic_zip';
export const TOOLS=[
 tool(WP_FILE_TOOLS[0],'List enrolled staging theme or plugin files','Browse eligible source files under the exact approved WordPress staging themes/plugins directory. Metadata only. No production.',object({site,directory:rel,offset:{type:'integer',minimum:0},limit:{type:'integer',minimum:1,maximum:250}},['site','directory'])),
 tool(WP_FILE_TOOLS[1],'Read exact enrolled staging source file segment','Return exact private UTF-8 bytes and SHA-256. Pin subsequent segments to the whole digest. No website writes.',object({site,path:rel,offset:{type:'integer',minimum:0},expected_sha256:str},['site','path','offset'])),
 tool(WP_FILE_TOOLS[2],'Prepare enrolled staging source file replacement','Existing theme/plugin text file only. Verify original and candidate SHA-256 and save private backup. No site write until exact plan approval.',object({site,path:rel,expected_sha256:str,expected_after_sha256:str,text:str}),true),
 tool(WP_FILE_TOOLS[3],'Prepare exact patch of enrolled staging source file','Replace up to 32 unique non-overlapping anchors in the independently verified original. No site write until exact plan approval.',object({site,path:rel,expected_sha256:str,expected_after_sha256:str,edits:{type:'array',minItems:1,maxItems:32,items:object({before:str,after:str})}}),true),
 tool(WP_FILE_TOOLS[4],'Apply approved staging WordPress file plan','Ask for explicit approval of this exact plan, file and original/new hashes before applying. No production.',approval,true,true),
 tool(WP_FILE_TOOLS[5],'Restore approved staging WordPress file plan','Ask for exact rollback approval; restore only this plan if current bytes and mapping match.',approval,true,true),
 tool(WP_FILE_TOOLS[6],'Check staging WordPress file plan','Verify private plan owner and report status, not a new write.',approval,true),
 tool('list_websites','Find authorized websites','Search the live Hostinger inventory within explicitly approved hosting orders. Returns up to 250 sites per page, including inventory-only platforms without file access. Use next_offset to continue; use list_subdomains for staging.',object({query:str,offset:{type:'integer',minimum:0},limit:{type:'integer',minimum:1,maximum:250}},[])),
 tool('list_subdomains','Find staging subdomains','List subdomains with independent provider root mappings for an exact parent website.',object({site})),
 tool('resolve_site','Verify the exact target','Resolve a site to its current parent, relative root and allowed capabilities. Never assume a test-looking name authorizes writes.',object({site})),
 tool('list_files','Browse website files','List provider file metadata for an explicit site-relative directory. This is not binary readback.',object({site,directory:rel,offset:{type:'integer',minimum:0}},['site','directory'])),
 tool('read_preview','Read provider text preview','Read up to 200 lines of a supported text file. Not a lossless backup.',object({site,path:rel})),
 tool('read_exact_text','Read exact authorized staging text','Read original UTF-8 bytes and SHA-256 from verified local staging or an independently approved SFTP test file. A public probe reports byte count and hash only; an explicitly pinned public theme stylesheet can return exact text.',object({site,path:rel})),
 {...tool(PROBE_NAME,'Download sinthetisch proefbestand','Maak een eenmalige download voor alleen de vaste synthetische PNG. Geen klantbestanden of wijzigingen.',object({source:{type:'string',enum:['self_test','staging_fixture']}}),false,false,cardMeta(PROBE_URI)),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:false,openWorldHint:false}},
 tool(LINK_PROBE_NAME,'Download a synthetic PNG via a link','One fixed public synthetic PNG only. Returns a standard MCP resource link without an app card or access to any website files.',object({})),
 {...tool(PACKAGE_SAVE_NAME,'Prepare signed-in staging fixture download','Prepare a one-use private browser download of the configured fixed WordPress core fixture from an exact approved staging site. No website writes.',object({site})),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:false,openWorldHint:true}},
 {...tool(STAGING_SAVE_NAME,'Prepare signed-in Concept 4 stylesheet download','Read only the fixed Concept 4 staging Twenty Twenty-Five style.css and prepare a one-time owner-verified browser download. No website writes.',object({})),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:false,openWorldHint:true}},
 {...tool(SAVE_PROBE_NAME,'Prepare signed-in test download','Prepare a one-time test for one fixed synthetic file. Open the resulting login page and verify the same GitHub owner. No website files.',object({})),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:false,openWorldHint:true}},
 tool(PRIVATE_PROBE_NAME,'Receive a private synthetic proof file','Returns one fixed synthetic binary file in the authenticated tool response. No link, site path or website files.',object({})),
 tool(SCOPED_MOVE_TOOLS[0],'Prepare a staging file rename or move','Only existing UTF-8 TXT or CSS files in the managed staging test directory and pre-existing private subdirectories. Plan only; use explicit approval for the exact source and destination.',object({...movePaths,expected_sha256:str}),true),
 tool(SCOPED_MOVE_TOOLS[1],'Apply exact approved staging file move','Apply only the approved move plan on the exact configured staging site, without replacing an existing destination.',moveApproval,true,true),
 tool(SCOPED_MOVE_TOOLS[2],'Restore a moved staging file','Return the moved file to its exact original path after explicit approval, only if the expected file still matches and original path is empty.',moveApproval,true,true),
 tool(EXACT_THEME_CSS_TOOLS[0],'Read exact segment of one privately configured staging stylesheet','Return exact UTF-8 bytes by offset and the original whole-file SHA-256. Pin later segments to that hash. No website write.',object({site,path:rel,offset:{type:'integer',minimum:0},expected_sha256:str},['site','path','offset'])),
 tool(VROOM_COPY_TOOL,'Prepare one isolated Vroom staging stylesheet copy','No website write. Prepare the fixed inactive stylesheet copy; creating copies exact source bytes and replacing adds one inert comment. Review the exact plan before applying.',object({site,path:rel,operation:{type:'string',enum:['create','replace']},source_sha256:str},['site','path','operation','source_sha256']),true),
 tool(CONFIGURED_COPY_TOOL,'Prepare configured staging stylesheet copy','No website write. Prepare creation or a fixed inert comment on one inactive copy, on an explicitly configured staging site. Exact plan approval and verified rollback remain required.',object({site,path:rel,operation:{type:'string',enum:['create','replace']},source_sha256:str}),true),
 tool(EXTENSION_COMMENT_TOOLS[0],'Prepare fixed staging comment','Concept 4 only. Prepare the one approved marker on one inactive fixed extension file; privately saves the original. No website write yet.',object({site,path:rel,expected_sha256:str}),true),
 tool(EXTENSION_COMMENT_TOOLS[1],'Apply approved fixed staging comment','Apply one exact approved fixed comment plan on Concept 4 staging. Immediately use the matching restore operation; never retry on uncertain outcome.',approval,true,true),
 tool(EXTENSION_COMMENT_TOOLS[2],'Restore exact staging extension file','Restore a fixed comment test from its verified exact private original and recheck SHA-256, mode and ownership.',approval,true,true),
 tool(EXTENSION_BASELINE_TOOL,'Check one exact staging extension file','Concept 4 staging only. Returns bytes count, SHA-256 and mode for one of two fixed harmless extension files. No contents, writes, theme activation or plugin activation.',object({site,path:rel})),
 tool('inspect_attachment','Verify attached file reception','Download the selected ChatGPT attachment into bounded memory and report its byte count and SHA-256. For recognized ZIP bytes, count entries in the ZIP directory without reading file contents or extracting. Set inspect_zip to false to skip the ZIP directory check. No storage or website changes.',object({file,inspect_zip:{type:'boolean'}},['file']),false,false,{'openai/fileParams':['file']}),
 tool(ZIP_CANARY_TOOL,'Extract one fixed synthetic ZIP','Only unpack the reviewed one-entry ZIP in memory and return SHA-256 for the fixed content. Do not write files or contact any website.',object({file}),false,false,{'openai/fileParams':['file']}),
 tool(ZIP_TEXT_TOOL,'Verify a TXT or CSS entry from a ZIP attachment','Read exactly one explicitly named UTF-8 TXT or CSS file from a small native ChatGPT attachment and verify its original bytes in memory. No website, contents returned or file writes.',object({file,member:str}),false,false,{'openai/fileParams':['file']}),
 tool(ZIP_STAGE_TOOL,'Prepare one approved Concept 4 staging CSS file from ZIP','Only probe.css inside one small native ChatGPT ZIP. Prepare a private create-only plan for an empty fixed destination; do not write to the website until approved.',object({site,path:rel,file,archive_sha256:str,entry_sha256:str}),true,false,{'openai/fileParams':['file']}),
 tool('prepare_attachment','Prepare attached file upload','Receive the selected ChatGPT file directly, create a durable private backup and exact-file plan. No website write. Existing-file replacement or explicitly allowed creation.',object({site,path:rel,operation:{type:'string',enum:['replace','create']},file}),true,false,{'openai/fileParams':['file']}),
 tool('prepare_sftp_stage_text','Prepare a staging file from text','Create or replace one isolated staging text or CSS fixture; no site writes until the exact plan is approved.',object({site,path:rel,operation:{type:'string',enum:['create','replace']},text:str,expected_sha256:str},['site','path','operation','text']),true),
 tool('prepare_sftp_stage_delete','Prepare deletion of one staging file','Privately back up the exact file and prepare a deletion plan; no site writes until exact approval.',object({site,path:rel,expected_sha256:str}),true),
 tool('prepare_text_change','Prepare exact text replacement','Prepare complete UTF-8 replacement text against an independently read exact original digest. No website write.',object({site,path:rel,expected_sha256:str,text:str}),true),
 tool('apply_file_plan','Apply approved staging file plan','Modify only the exact approved file after reviewing target, digests and backup. Ask for approval of this exact change; do not infer it from a prepared plan.',approval,true,true),
 tool('rollback_file_plan','Restore approved staging file','Restore the exact verified original or remove only the file created by this plan, if current bytes and identity still match. Ask for approval.',approval,true,true),
 tool('file_plan_status','Read private plan status','Verify ownership and report whether an exact plan is prepared, applied, rolled back or requires recovery.',approval),
 tool('run_sftp_write_canary','Run one approved staging file fixture','Only test.concept-webactueel-4.com/hmp-qa-sftp-proef/bewijs.txt. Creates, replaces, restores and removes its own fixture. Never call without exact user approval.',object({site,approval_sha256:str}),true,true),
 tool('run_sftp_move_canary','Test staging file rename and move','Only the fixed synthetic fixture on the one explicitly configured staging site. Rename, move, reverse and remove it; never call without approval of the exact staging plan.',object({site,approval_sha256:str}),true,true),
 tool('inspect_site_cache','Inspect cache layers without changing them','Detect active WordPress caching plugins, supported page builders and exact Hostinger server/CDN states. Return a read-only order of operations; nothing is cleared.',object({site})),
 tool(LAYER_TOOL,'Clear one supported cache layer','After the user approves the exact site and layer, clear that layer only. Use the available steps from inspect_site_cache. No other layer is cleared; do not retry an uncertain result.',object({site,confirm_site:site,layer:{type:'string',enum:LAYERS},confirm_layer:{type:'string',enum:LAYERS}}),true,true),
 tool('clear_staging_cache','Clear verified staging cache','Apply only the cache operation configured for the explicitly confirmed staging site. Elementor-only scope regenerates generated CSS; it does not clear WP Rocket or the CDN.',object({site,confirm_site:site}),true,true),
 tool(ROCKET_TEST7_TOOL,'Clear only the test7 WP Rocket homepage cache files','Requires exact approval for the test7 homepage. Only removes the two generated HTTPS homepage cache files; no recursive delete, plugin hooks, or Hostinger CDN operation.',object({site,confirm_site:site}),true,true),
 tool(STAGING_SERVER_CACHE_TOOL,'Purge Concept 8 staging server cache','Only the confirmed Concept 8 test subdomain; refuses unless Hostinger independently verifies active server cache and inactive CDN.',object({site,confirm_site:site}),true,true),
 tool(STAGING_CDN_TOOL,'Purge Concept 4 staging CDN only','One exact Concept 4 staging CDN purge after explicit approval of test.concept-webactueel-4.com. Never clears the principal site, server cache or WordPress plugin.',object({site,confirm_site:site}),true,true),
 tool('clear_site_cdn','Purge one approved Hostinger CDN','After the user explicitly approves the exact domain, purge only its Hostinger CDN. Supports individually enabled primary sites. Does not clear WordPress plugin or origin caches.',object({site,confirm_site:site}),true,true)
];
function result(data){const hidden=data?.[widgetMeta],link=data?.[binaryResourceLink],embedded=data?.[privateProbeContent];return {content:[{type:'text',text:JSON.stringify(data)},...(link?[link]:[]),...(embedded?[embedded]:[])],structuredContent:data,...(hidden?{_meta:hidden}:{})};}
export function staticCardTool(toolDescriptor){
 return {...toolDescriptor,title:'Statische kaartproef',description:'Toon uitsluitend vaste testtekst in een kaart, zonder scripts, download of websitebestanden.',
  inputSchema:object({source:{type:'string',const:'self_test'}}),
  _meta:{...toolDescriptor._meta,...cardMeta(STATIC_PROBE_URI)}};
}

export function handler({provider,storage,policies,sftp,sftpStage,extensionComments,exactThemeCss,exactThemeCssOwner,exactThemeCssWrite,wpFiles,configuredThemeCopies=new Map(),stagingMoves,concept4CdnProvider,concept8ServerCacheProvider,layerStagingCdnProvider,cacheLayerEnabled=false,cdnTargets=new Map(),cdnProvider,wpCacheTargets=new Map(),binaryDownloadProbe,syntheticLinkProbe,privateSyntheticProbe,authenticatedSave,authenticatedSaveTool=SAVE_PROBE_NAME,zipCanaryEnabled=false,zipTextEnabled=false,zipStageEnabled=false}){
 let concept4CdnAttempted=false,concept8ServerCacheAttempted=false;
 const layerInFlight=new Set();
 const elementorTarget=r=>{
  const target=wpCacheTargets.get(r.domain),policy=sftpStage?.policies?.get(r.domain);
  return target?.mode==='elementor_css'&&sftp?.configured(r.domain)&&sftpStage?.enabled&&r.type==='wordpress'&&
    r.domain!==r.parent&&r.parent===target.parent&&r.root===target.root&&r.order===target.order&&
    policy?.parent===r.parent&&policy?.root===r.root;
 };
 const primaryCdnTarget=r=>r.domain===r.parent&&r.relativeRoot===''&&Number.isSafeInteger(r.order)&&
   cdnTargets.get(r.domain)===r.order&&cdnProvider?.orders?.includes(r.order);
 const stagingCdnTarget=r=>{
  const p=sftpStage?.policies?.get(r.domain);
  return r.domain===CANARY_SITE&&sftpStage?.enabled&&p?.site===r.domain&&p.parent===r.parent&&p.root===r.root&&
    layerStagingCdnProvider?.orders?.length===1&&layerStagingCdnProvider.orders[0]===r.order;
 };

 return async function call(name,args,actor){
  const desc=TOOLS.find(t=>t.name===name);need(desc,'UNKNOWN_TOOL');
  need(actor?.scopes?.has('hosting:read'),'INSUFFICIENT_SCOPE');if(!desc.annotations.readOnlyHint)need(actor.scopes.has('hosting:stage'),'INSUFFICIENT_SCOPE');
  if(WP_FILE_TOOLS.includes(name)){
   need(wpFiles&&typeof exactThemeCssOwner==='string'&&actor.subject===exactThemeCssOwner,'WP_FILE_OWNER_NOT_AUTHORIZED');
   switch(name){
    case WP_FILE_TOOLS[0]:return wpFiles.list(args);
    case WP_FILE_TOOLS[1]:return wpFiles.readSegment(args);
    case WP_FILE_TOOLS[2]:return wpFiles.prepareText(actor.subject,args);
    case WP_FILE_TOOLS[3]:return wpFiles.preparePatch(actor.subject,args);
    case WP_FILE_TOOLS[4]:return wpFiles.apply(actor.subject,args);
    case WP_FILE_TOOLS[5]:return wpFiles.rollback(actor.subject,args);
    case WP_FILE_TOOLS[6]:return wpFiles.status(actor.subject,args);
   }
  }
  if(EXACT_CSS_WRITE_ACTIONS.includes(name)&&exactThemeCss?.pin&&exactThemeCss.pin.site===args?.site&&exactThemeCss.pin.path===args?.path){
   need(exactThemeCssWrite&&typeof exactThemeCssOwner==='string'&&actor.subject===exactThemeCssOwner&&actor.scopes.has('hosting:stage'),'EXACT_THEME_CSS_WRITE_NOT_AUTHORIZED');
   if(name==='prepare_text_change')return exactThemeCssWrite.prepareText(actor.subject,args);
   if(name==='apply_file_plan')return exactThemeCssWrite.apply(actor.subject,args);
   if(name==='rollback_file_plan')return exactThemeCssWrite.rollback(actor.subject,args);
   return exactThemeCssWrite.status(actor.subject,args);
  }
  const selected=sftpStage?.target(args?.site,args?.path)?sftpStage:storage;
  const profile=configuredThemeCopies.get(args?.site);
  if(args?.path===CONFIGURED_THEME_COPY_PATH){
    need(profile&&actor.subject===exactThemeCssOwner&&selected===sftpStage&&sftpStage?.isConfiguredThemeCopy(args.site,args.path)&&
      [CONFIGURED_COPY_TOOL,'apply_file_plan','rollback_file_plan','file_plan_status','read_exact_text','prepare_sftp_stage_delete'].includes(name),
      'CONFIGURED_THEME_COPY_NOT_AUTHORIZED');
    // Recheck the exact package, WordPress type and root on every access.
    await profile.reader.scope(args.site,profile.reader.pin.path);
  }
  if(args?.site===VROOM_COPY_SITE&&args?.path===VROOM_COPY_PATH)
   need(sftpStage?.isVroomCopy(args.site,args.path)&&exactThemeCss&&actor.subject===exactThemeCssOwner&&
    [VROOM_COPY_TOOL,'apply_file_plan','rollback_file_plan','file_plan_status','read_exact_text','prepare_sftp_stage_delete'].includes(name),'VROOM_COPY_NOT_AUTHORIZED');
  switch(name){
   case 'list_websites':{
    obj(args,[],['query','offset','limit']);const q=args.query??'',offset=args.offset??0,limit=args.limit??250;
    need(typeof q==='string'&&q.length<=150,'INVALID_QUERY');
    need(Number.isSafeInteger(offset)&&offset>=0,'INVALID_OFFSET');
    need(Number.isSafeInteger(limit)&&limit>=1&&limit<=250,'INVALID_LIMIT');
    const all=await provider.websites({includeInventoryOnly:true});
    const matches=all.filter(w=>w.domain.includes(q.toLowerCase())).sort((a,b)=>a.domain<b.domain?-1:a.domain>b.domain?1:0);
    const page=matches.slice(offset,offset+limit),next=offset+page.length,truncated=next<matches.length;
    const byType=new Map();let inventoryOnly=0;
    for(const w of matches){byType.set(w.type,(byType.get(w.type)??0)+1);if(w.inventoryOnly)inventoryOnly++;}
    return {matches:page.map(w=>w.inventoryOnly?{site:w.domain,type:w.type,environment:'inventory_only',enabled:w.enabled,provider_read_available:false}:{site:w.domain,type:w.type,environment:'primary_or_unclassified'}),total:matches.length,truncated,summary:{hosting_packages:new Set(matches.map(w=>w.order).filter(Number.isSafeInteger)).size,inventory_only:inventoryOnly,with_provider_file_mapping:matches.length-inventoryOnly,by_type:Object.fromEntries(byType)},...(truncated?{next_offset:next}:{}),...(args.offset!==undefined||args.limit!==undefined?{offset,limit}:{})};
   }
   case 'list_subdomains':{
    obj(args,['site']);const w=await provider.resolve(domain(args.site));need(w.parent===w.domain,'PARENT_WEBSITE_REQUIRED');
    return {site:w.domain,subdomains:(await provider.subdomains(w)).map(s=>{
      const compatible=p=>p?.site===s.domain&&p.parent===s.parent&&p.root===s.root;
      const configured=compatible(policies.get(s.domain))||compatible(sftpStage?.policies.get(s.domain));
      return {site:s.domain,relative_root:s.relativeRoot,environment:configured?'configured_staging_candidate':'unclassified',exact_sftp_binding_configured:sftp?.configured(s.domain)===true};
    })};
   }
   case 'resolve_site':{
    obj(args,['site']);const r=await provider.resolve(domain(args.site));
    const sameTarget=sc=>['domain','parent','account','order','root','relativeRoot'].every(k=>sc?.site?.[k]===r[k]);
    async function matchingScope(engine){
     if(!engine?.policies?.has(r.domain))return null;
     try{const sc=await engine.scope(r.domain);return sameTarget(sc)?sc:null;}catch(e){if(e instanceof GateError&&['STAGING_POLICY_OR_MAPPING_MISMATCH','SITE_NOT_FOUND_OR_AMBIGUOUS','AMBIGUOUS_SUBDOMAIN'].includes(e.code))return null;throw e;}
    }
    const [local,remote]=await Promise.all([matchingScope(storage),matchingScope(sftpStage)]);
    const hasStageScope=Boolean(local||remote);
    const route=remote&&sftpStage.enabled?'sftp_staging':local&&storage.enabled?'local_staging':null;
    const stagePermission=actor.scopes.has('hosting:stage');
    const wpc=wpCacheTargets.get(r.domain);
    const wpQualified=Boolean(stagePermission&&remote&&wpc&&wpc.parent===r.parent&&wpc.root===r.root&&wpc.order===r.order);
    let wpProbe;
    if(wpQualified){
      try{wpProbe=await sftp.stagingWpCache(r.domain,'probe');}
      catch(e){wpProbe={status:'WP_STAGING_PROBE_NOT_VERIFIED',reason:e instanceof GateError?e.code:'WP_CACHE_UNVERIFIED'};}
    }
    return {site:r.domain,parent:r.parent,relative_root:r.relativeRoot,type:r.type??'unknown',environment:hasStageScope?'approved_staging':r.domain!==r.parent?'unclassified_subdomain':'primary_or_unclassified',
     file_write_configured:route!==null,local_storage_preflight:'REQUIRED_PER_FILE',provider_read_available:true,
     capabilities:{provider_files:'mapped_not_probed',exact_read:route==='sftp_staging'?'staging_policy_and_pinned_sftp_paths':sftp?.configured(r.domain)?'pinned_sftp_paths_only':local&&storage.enabled?'local_staging_policy_only':'not_configured',
      stage_file_plan_route:stagePermission?route:null,stage_write_authorized:stagePermission&&route!==null,
      ...(wpFiles?.matches(r)&&actor.subject===exactThemeCssOwner?{staging_wp_files:stagePermission?'read_and_plan_configured_not_probed':'read_configured_not_probed'}:{}),
      ...(exactThemeCssWrite&&stagePermission&&actor.subject===exactThemeCssOwner&&r.domain===exactThemeCssWrite.pin.site&&r.root===exactThemeCssWrite.pin.root&&r.parent===exactThemeCssWrite.pin.parent&&r.account===exactThemeCssWrite.pin.account&&r.order===exactThemeCssWrite.pin.order&&r.relativeRoot===exactThemeCssWrite.pin.relativeRoot&&r.type==='wordpress'?{exact_theme_css_write:'private_digest_pair_configured_not_probed'}:{}),
      cache:local?.policy.allowCache&&stagePermission?'hostinger_staging_only':'not_configured',
      hostinger_cdn:stagePermission&&cdnTargets.get(r.domain)===r.order&&r.parent===r.domain&&r.relativeRoot===''?'configured_not_probed':'not_configured',
      production_file_writes:'not_exposed',wp_rocket:'not_exposed',elementor_css:wpQualified&&wpc.mode==='elementor_css'&&wpProbe?.elementor===true?'staging_only_preflight_required':'not_exposed'},
     ...(wpProbe?{wordpress_cache_probe:wpProbe}:{}),
     note:'Configuration is not proof of filesystem access or a successful write. Always verify the exact file. Provider previews are not backups.'};
   }
   case 'list_files':{obj(args,['site','directory'],['offset']);const r=await provider.resolve(domain(args.site));return provider.listFiles(r,relative(args.directory,true),args.offset??0);}
   case 'read_preview':{obj(args,['site','path']);need(/\.(php|css|js|mjs|html|htm|json|txt|md)$/i.test(args.path),'TEXT_FILE_REQUIRED');const r=await provider.resolve(domain(args.site));return provider.preview(r,filePath(args.path));}
   case 'read_exact_text':{obj(args,['site','path']);if(selected===sftpStage)return sftpStage.readText(args.site,args.path);if(sftp?.configured(args.site))return sftp.read(args.site,args.path);return storage.readText(args.site,args.path);}
   case SCOPED_MOVE_TOOLS[0]:need(stagingMoves,'STAGING_MOVE_NOT_ENABLED');return stagingMoves.prepareMove(actor.subject,args);
   case SCOPED_MOVE_TOOLS[1]:need(stagingMoves,'STAGING_MOVE_NOT_ENABLED');return stagingMoves.turnMove(actor.subject,args,false);
   case SCOPED_MOVE_TOOLS[2]:need(stagingMoves,'STAGING_MOVE_NOT_ENABLED');return stagingMoves.turnMove(actor.subject,args,true);
   case VROOM_COPY_TOOL:{
    obj(args,['site','path','operation','source_sha256']);
    need(sftpStage?.isVroomCopy(args.site,args.path)&&exactThemeCss&&actor.subject===exactThemeCssOwner&&['create','replace'].includes(args.operation),'VROOM_COPY_NOT_AUTHORIZED');
    const original=await exactThemeCss.readVerifiedSource(args.site,exactThemeCss.pin.path,args.source_sha256);
    const data=args.operation==='create'?original:Buffer.concat([original,COPY_MARKER]);
    return sftpStage.prepare(actor.subject,args.site,args.path,args.operation,data,args.operation==='replace'?args.source_sha256:null,{requireExistingDirectory:args.operation==='create'});
   }
   case CONFIGURED_COPY_TOOL:{
    obj(args,['site','path','operation','source_sha256']);
    need(profile&&args.path===CONFIGURED_THEME_COPY_PATH&&args.source_sha256===profile.sourceSha256&&
      ['create','replace'].includes(args.operation),'CONFIGURED_THEME_COPY_NOT_AUTHORIZED');
    const original=await profile.reader.readVerifiedSource(args.site,profile.reader.pin.path,profile.sourceSha256);
    const data=args.operation==='create'?original:Buffer.concat([original,COPY_MARKER]);
    return sftpStage.prepare(actor.subject,args.site,args.path,args.operation,data,args.operation==='replace'?profile.sourceSha256:null,
      {requireExistingDirectory:args.operation==='create'});
   }
   case EXACT_THEME_CSS_TOOLS[0]:{
    const reader=profile?.reader??exactThemeCss;
    need(reader&&typeof exactThemeCssOwner==='string'&&actor.subject===exactThemeCssOwner,'EXACT_THEME_CSS_NOT_AUTHORIZED');
    if(profile){
      obj(args,['site','path','offset'],['expected_sha256']);
      need((args.offset===0&&args.expected_sha256===undefined)||args.expected_sha256===profile.sourceSha256,'BASELINE_DIGEST_MISMATCH');
      return reader.readSegment({...args,expected_sha256:profile.sourceSha256});
    }
    return reader.readSegment(args);
   }
   case EXTENSION_COMMENT_TOOLS[0]:need(extensionComments,'EXTENSION_COMMENT_NOT_ENABLED');return extensionComments.prepareComment(actor.subject,args);
   case EXTENSION_COMMENT_TOOLS[1]:need(extensionComments,'EXTENSION_COMMENT_NOT_ENABLED');return extensionComments.applyComment(actor.subject,args);
   case EXTENSION_COMMENT_TOOLS[2]:need(extensionComments,'EXTENSION_COMMENT_NOT_ENABLED');return extensionComments.restoreComment(actor.subject,args);
   case EXTENSION_BASELINE_TOOL:obj(args,['site','path']);need(sftp,'EXTENSION_BASELINE_NOT_ENABLED');return sftp.inspectExtensionBaseline(args.site,args.path);
   case 'run_sftp_write_canary':obj(args,['site','approval_sha256']);need(sftp,'CANARY_APPROVAL_REQUIRED');return sftp.runCanary(args.site,args.approval_sha256);
   case 'run_sftp_move_canary':obj(args,['site','approval_sha256']);need(sftp&&approvedMoveCanary(args.site,args.approval_sha256),'MOVE_CANARY_APPROVAL_REQUIRED');return sftp.runMoveCanary(args.site,args.approval_sha256);
   case PACKAGE_SAVE_NAME:obj(args,['site'],['path']);need(authenticatedSave&&name===authenticatedSaveTool,'SAVE_PROBE_NOT_ENABLED');return authenticatedSave.issue(actor,domain(args.site),args.path);
   case STAGING_SAVE_NAME:
   case SAVE_PROBE_NAME:obj(args,[]);need(authenticatedSave&&name===authenticatedSaveTool,'SAVE_PROBE_NOT_ENABLED');return authenticatedSave.issue(actor);
   case PRIVATE_PROBE_NAME:obj(args,[]);need(privateSyntheticProbe,'PRIVATE_SYNTHETIC_PROBE_NOT_ENABLED');return privateSyntheticProbe(actor);
   case LINK_PROBE_NAME:obj(args,[]);need(syntheticLinkProbe,'SYNTHETIC_LINK_NOT_ENABLED');return syntheticLinkProbe.issue();
   case PROBE_NAME:{obj(args,['source']);need(binaryDownloadProbe,'BINARY_PROBE_NOT_ENABLED');return binaryDownloadProbe.issue(args.source);}
   case 'inspect_attachment':obj(args,['file'],['inspect_zip']);need(args.inspect_zip===undefined||typeof args.inspect_zip==='boolean','INVALID_ZIP_INSPECTION_OPTION');return storage.inspectAttachment(args.file,{inspectZip:args.inspect_zip});
   case ZIP_CANARY_TOOL:obj(args,['file']);need(zipCanaryEnabled,'ZIP_CANARY_NOT_ENABLED');return storage.extractAttachedZipCanary(args.file);
   case ZIP_TEXT_TOOL:obj(args,['file','member']);need(zipTextEnabled,'ZIP_TEXT_NOT_ENABLED');return storage.inspectAttachedZipMember(args.file,args.member);
   case ZIP_STAGE_TOOL:{
    obj(args,['site','path','file','archive_sha256','entry_sha256']);
    need(zipStageEnabled&&sftpStage,'ZIP_STAGING_NOT_ENABLED');
    need(args.site===CANARY_SITE&&args.path===NATIVE_QA_FIXTURE&&sftpStage.target(args.site,args.path),'ZIP_STAGING_TARGET_NOT_AUTHORIZED');
    const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
    need(hash(args.archive_sha256)&&hash(args.entry_sha256),'ZIP_STAGING_DIGEST_REQUIRED');
    const sc=await sftpStage.scope(args.site,args.path);
    need(sc.site.parent==='concept-webactueel-4.com'&&sc.site.relativeRoot==='test','CANARY_STAGING_ONLY');
    const {contents,receipt}=await storage.extractAttachedZipMember(args.file,'probe.css');
    need(receipt.archive_sha256===args.archive_sha256&&receipt.entry_sha256===args.entry_sha256,'ZIP_STAGING_DIGEST_MISMATCH');
    const plan=await sftpStage.prepare(actor.subject,args.site,args.path,'create',contents,null,{requireExistingDirectory:true,sourceArchiveSha256:receipt.archive_sha256});
    return {...plan,member:receipt.member,archive_sha256:receipt.archive_sha256,website_changed:false};
   }
   case 'prepare_attachment':return selected.prepareAttachment(actor.subject,args);
   case 'prepare_sftp_stage_text':{
    obj(args,['site','path','operation','text'],['expected_sha256']);
    need(selected===sftpStage&&sftpStage,'STAGING_SFTP_ONLY');
    need(typeof args.text==='string'&&Buffer.byteLength(args.text)<=65536&&['create','replace'].includes(args.operation),'INVALID_TEXT_CHANGE');
    const hash=args.expected_sha256??null;
    need(args.operation==='create'?hash===null:typeof hash==='string'&&/^[a-f0-9]{64}$/.test(hash),'BASELINE_DIGEST_REQUIRED');
    return sftpStage.prepare(actor.subject,args.site,args.path,args.operation,Buffer.from(args.text),hash);
   }
   case 'prepare_sftp_stage_delete':need(selected===sftpStage&&sftpStage,'STAGING_SFTP_ONLY');return sftpStage.prepareDelete(actor.subject,args);
   case 'prepare_text_change':{
    // Native preparation only on the exact scoped QA fixture; never applies a plan.
    if(sftpStage&&selected===sftpStage&&(args.site===CANARY_SITE||sftpStage.fixtureOnlySites?.has(args.site))&&args.path===NATIVE_QA_FIXTURE){
     obj(args,['site','path','expected_sha256','text']);
     if(args.expected_sha256===sha(Buffer.from('HMP_QA_MISSING_BASELINE_V1'))){
      need(typeof args.text==='string'&&args.text!==''&&Buffer.byteLength(args.text)<=65536&&args.text!=='[[HMP QA DELETE V1]]','INVALID_TEXT_CHANGE');
      return sftpStage.prepare(actor.subject,args.site,args.path,'create',Buffer.from(args.text));
     }
     if(args.text==='[[HMP QA DELETE V1]]')return sftpStage.prepareDelete(actor.subject,{site:args.site,path:args.path,expected_sha256:args.expected_sha256});
    }
    return selected.prepareText(actor.subject,args);
   }
   case 'apply_file_plan':{
    if(args?.plan_id!=='sftp-write-canary-v1')return selected.apply(actor.subject,args);
    obj(args,['plan_id','approval_sha256','site','path']);
    need(sftp&&args.site===CANARY_SITE&&args.path===CANARY_PLAN.directory+'/'+CANARY_PLAN.file&&args.approval_sha256===CANARY_APPROVAL,'CANARY_APPROVAL_REQUIRED');
    return sftp.runCanary(args.site,args.approval_sha256);
   }
   case 'rollback_file_plan':return selected.rollback(actor.subject,args);
   case 'file_plan_status':return selected.status(actor.subject,args);
   case 'inspect_site_cache':{
    obj(args,['site']);
    const r=await provider.resolve(domain(args.site));
    const cache=await provider.inspectCache(r);
    const stage=actor.scopes.has('hosting:stage');
    const exactHostingTarget=r.domain===r.parent&&r.relativeRoot==='';
    const available=[];
    if(stage&&(primaryCdnTarget(r)||stagingCdnTarget(r)))available.push('hostinger_cdn_only');
    if(stage&&elementorTarget(r))available.push('elementor_css');
    if(stage&&cacheLayerEnabled&&sftp?.rocketHomeConfigured?.(r))available.push('wp_rocket_home');
    return {site:r.domain,...cache,plan:cacheSequence(r.domain,cache,{stage,exactHostingTarget,available,
     separateCdn:cacheLayerEnabled})};
   }
   case LAYER_TOOL:{
    obj(args,['site','confirm_site','layer','confirm_layer']);
    const exact=domain(args.site),layer=args.layer;
    need(cacheLayerEnabled&&exact===domain(args.confirm_site)&&LAYERS.includes(layer)&&layer===args.confirm_layer,'EXACT_CACHE_LAYER_APPROVAL_REQUIRED');
    const key=exact+':'+layer;
    need(!layerInFlight.has(key),'CACHE_LAYER_OPERATION_IN_PROGRESS');
    layerInFlight.add(key);
    try{
     const r=await provider.resolve(exact);
     need(r.domain===exact,'CACHE_LAYER_NOT_AUTHORIZED');
     if(layer==='wp_rocket_home'){
      need(exact===ROCKET_TEST7_SITE&&sftp?.rocketHomeConfigured?.(r),'CACHE_LAYER_NOT_AUTHORIZED');
      return await sftp.clearRocketHome(exact);
     }
     const cdn=layer==='hostinger_cdn_only';
     need(cdn?(stagingCdnTarget(r)||primaryCdnTarget(r)):elementorTarget(r),'CACHE_LAYER_NOT_AUTHORIZED');
     const state=await provider.inspectCache(r);
     if(cdn){
      need(state.cdn_cache==='active','CACHE_LAYER_NOT_VERIFIED_ACTIVE');
      return stagingCdnTarget(r)?await layerStagingCdnProvider.purgeConcept4StagingCdn(r):await cdnProvider.purgeCdn(r);
     }
     need(state.page_builders.some(x=>x.id==='elementor'),'CACHE_LAYER_NOT_VERIFIED_ACTIVE');
     const sc=await sftpStage.scope(exact);
     need(sc.site.domain===r.domain&&sc.site.account===r.account&&sc.site.order===r.order&&sc.site.parent===r.parent&&sc.site.root===r.root,'CACHE_LAYER_MAPPING_CHANGED');
     return {site:exact,...await sftp.stagingWpCache(exact,'elementor_css'),scope:'elementor_generated_files'};
    }finally{layerInFlight.delete(key);}
   }
   case 'clear_staging_cache':{
    obj(args,['site','confirm_site']);
    const t=wpCacheTargets.get(args.site);
    if(!t)return storage.clearCache(args.site,args.confirm_site);
    const exact=domain(args.site);need(exact===domain(args.confirm_site),'CONFIRM_EXACT_SITE');
    need(t.mode==='elementor_css'&&sftp&&sftpStage?.enabled&&sftpStage.policies.has(exact),'WP_CACHE_SCOPE_NOT_AUTHORIZED');
    const sc=await sftpStage.scope(exact);
    need(sc.site.domain===exact&&sc.site.parent===t.parent&&sc.site.root===t.root&&sc.site.order===t.order&&sc.site.type==='wordpress','WP_CACHE_SCOPE_NOT_AUTHORIZED');
    return {site:exact,...await sftp.stagingWpCache(exact,t.mode),scope:'elementor_generated_files'};
   }
   case ROCKET_TEST7_TOOL:{
    obj(args,['site','confirm_site']);
    need(sftp&&args.site===ROCKET_TEST7_SITE&&args.confirm_site===ROCKET_TEST7_SITE,'CONFIRM_EXACT_SITE');
    return sftp.purgeTest7RocketHome(args.site);
   }
   case STAGING_SERVER_CACHE_TOOL:{
    obj(args,['site','confirm_site']);
    need(args.site===SERVER_CACHE_TEST_SITE&&args.confirm_site===SERVER_CACHE_TEST_SITE,'CONFIRM_EXACT_SITE');
    need(concept8ServerCacheProvider&&sftpStage?.enabled&&sftpStage.policies.has(SERVER_CACHE_TEST_SITE),'STAGING_SERVER_CACHE_NOT_AUTHORIZED');
    need(!concept8ServerCacheAttempted,'STAGING_SERVER_CACHE_ALREADY_ATTEMPTED');
    concept8ServerCacheAttempted=true;
    const {site}=await sftpStage.scope(SERVER_CACHE_TEST_SITE);
    return concept8ServerCacheProvider.purgeConcept8StagingServerCache(site);
   }
   case STAGING_CDN_TOOL:{
    obj(args,['site','confirm_site']);
    need(args.site===CANARY_SITE&&args.confirm_site===CANARY_SITE,'CONFIRM_EXACT_SITE');
    need(concept4CdnProvider&&sftpStage?.enabled&&sftpStage.policies.has(CANARY_SITE),'STAGING_CDN_NOT_AUTHORIZED');
    need(!concept4CdnAttempted,'STAGING_CDN_ALREADY_ATTEMPTED');
    concept4CdnAttempted=true;
    const {site}=await sftpStage.scope(CANARY_SITE);
    return concept4CdnProvider.purgeConcept4StagingCdn(site);
   }
   case 'clear_site_cdn':{
    obj(args,['site','confirm_site']);const exact=domain(args.site);
    need(exact===domain(args.confirm_site),'CONFIRM_EXACT_SITE');
    const order=cdnTargets.get(exact);need(cdnProvider&&Number.isSafeInteger(order),'CDN_SITE_NOT_AUTHORIZED');
    const r=await provider.resolve(exact);
    need(r.domain===exact&&r.parent===exact&&r.relativeRoot===''&&r.order===order,'CDN_SITE_MAPPING_CHANGED');
    return cdnProvider.purgeCdn(r);
   }
   default:throw new GateError('UNKNOWN_TOOL');
  }
 };
}
const MAX_BODY=256*1024;
const HEADERS={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
function send(res,status,value=null,extra={}){const b=value===null?null:JSON.stringify(value);res.writeHead(status,{...HEADERS,...extra,...(b===null?{}:{'Content-Type':'application/json; charset=utf-8','Content-Length':Buffer.byteLength(b)})});res.end(b??undefined);}
async function body(req){let total=0;const chunks=[];const advertised=req.headers['content-length'];need(advertised===undefined||/^\d+$/.test(advertised)&&Number(advertised)<=MAX_BODY,'BODY_TOO_LARGE');for await(const c of req){total+=c.length;need(total<=MAX_BODY,'BODY_TOO_LARGE');chunks.push(c);}const raw=Buffer.concat(chunks);try{return {message:JSON.parse(raw),raw};}catch{throw new GateError('INVALID_JSON');}}
export function createServer({publicUrl,issuer,authenticate,invoke,ready=true,oauthHandler,allowedOrigins=['https://chatgpt.com'],acceptedHosts=[],toolCatalog=TOOLS.filter(t=>!WP_FILE_TOOLS.includes(t.name)&&t.name!==PROBE_NAME&&t.name!==LINK_PROBE_NAME&&t.name!==PRIVATE_PROBE_NAME&&t.name!==SAVE_PROBE_NAME&&t.name!==STAGING_SAVE_NAME&&t.name!==PACKAGE_SAVE_NAME&&t.name!==ZIP_STAGE_TOOL&&t.name!==ZIP_CANARY_TOOL&&t.name!==ZIP_TEXT_TOOL&&t.name!==EXTENSION_BASELINE_TOOL&&t.name!==STAGING_CDN_TOOL&&t.name!==STAGING_SERVER_CACHE_TOOL&&t.name!==ROCKET_TEST7_TOOL&&t.name!==LAYER_TOOL&&!EXTENSION_COMMENT_TOOLS.includes(t.name)&&t.name!==VROOM_COPY_TOOL&&t.name!==CONFIGURED_COPY_TOOL&&!EXACT_THEME_CSS_TOOLS.includes(t.name)&&!SCOPED_MOVE_TOOLS.includes(t.name)&&t.name!=='run_sftp_move_canary'),binaryDownloadProbe,syntheticLinkProbe,authenticatedSave,validateMessage,protectedMetadata=true,modernProtocol=false,diagnostic=()=>{}}){
 const resource=new URL('/mcp',publicUrl).href,metadata=new URL('/.well-known/oauth-protected-resource/mcp',publicUrl).href;
 const host=new URL(publicUrl).host;const hosts=new Set([host,...acceptedHosts]);const origins=new Set([...allowedOrigins,new URL(publicUrl).origin]);let active=0,traceWindow=0,traceCount=0;
 const server=http.createServer({maxHeaderSize:32768,requestTimeout:30000,headersTimeout:10000},async(req,res)=>{
  // Log only fixed operation categories and HTTP status, never URLs, cookies,
  // account IDs, token values, arguments, request bodies or response contents.
  const pathname=(req.url??'').split('?')[0];
  const route=pathname==='/mcp'?'mcp':pathname==='/healthz'?'health':pathname.startsWith('/.well-known/')?'metadata':pathname==='/token'?'token':pathname==='/authorize'||pathname.startsWith('/authorize/')?'authorize':pathname.startsWith('/oauth/interaction/')?'interaction':pathname==='/oauth/github/start'?'github_start':pathname==='/oauth/github/callback'?'github_callback':'other';
  let rpc=pathname==='/mcp'&&req.headers['mcp-method']==='resources/read'?'resources/read':'none',auth='not_checked',reason='none';
  res.once('finish',()=>{
   const minute=Math.floor(Date.now()/60000);if(minute!==traceWindow){traceWindow=minute;traceCount=0;}
   if(traceCount>=120)return;traceCount++;
   try{diagnostic('HMP_HTTP route='+route+' status='+res.statusCode+' rpc='+rpc+' auth='+auth+' reason='+reason);}catch{}
  });
  try{
   if(!hosts.has(req.headers.host)||req.headers.origin!==undefined&&!origins.has(req.headers.origin))return send(res,403,{error:'INVALID_HOST_OR_ORIGIN'});
   if(req.url==='/healthz'&&req.method==='GET')return send(res,ready?200:503,{service:'Hostinger Manager Plus',version:VERSION,status:ready?'configured':'setup_required'});
   if((req.url==='/.well-known/oauth-protected-resource/mcp'||req.url==='/.well-known/oauth-protected-resource')&&req.method==='GET'){
    if(!ready)return send(res,503,{error:'SETUP_REQUIRED'});if(!protectedMetadata)return send(res,404,{error:'NOT_FOUND'});return send(res,200,{resource,authorization_servers:[issuer],scopes_supported:['hosting:read','hosting:stage'],bearer_methods_supported:['header'],resource_name:'Hostinger Manager Plus'});
   }
   if(ready&&(binaryDownloadProbe?.serve(req,res)||syntheticLinkProbe?.serve(req,res)))return;
   if(ready&&authenticatedSave&&await authenticatedSave.serve(req,res))return;
   if(pathname.startsWith(SAVE_PREFIX)||pathname==='/oauth/github/callback'&&new URL(req.url,publicUrl).searchParams.getAll('state').some(v=>v.startsWith(SAVE_STATE_PREFIX)))return send(res,404,{error:'NOT_FOUND'});
   if(req.url!=='/mcp'&&oauthHandler){await oauthHandler(req,res);return;}
   if(req.url!=='/mcp')return send(res,404,{error:'NOT_FOUND'});
   if(!ready)return send(res,503,{error:'SETUP_REQUIRED'});
   if(active>=8)return send(res,429,{error:'BUSY'},{'Retry-After':'5'});active++;
   try{
    let actor;try{actor=await authenticate(req.headers.authorization);auth='verified';}catch(e){auth=req.headers.authorization===undefined?'missing':'rejected';reason=e instanceof GateError&&['AUTH_REQUIRED','INVALID_TOKEN','INVALID_TOKEN_KEY','INVALID_TOKEN_SIGNATURE','TOKEN_POLICY_REJECTED','INSUFFICIENT_SCOPE','INVALID_JWKS'].includes(e.code)?e.code:'AUTH_FAILED';return send(res,401,{error:'AUTHORIZATION_REQUIRED'},protectedMetadata?{'WWW-Authenticate':'Bearer resource_metadata="'+metadata+'", scope="hosting:read", error="invalid_token"'}:{'WWW-Authenticate':'Bearer'});}
    if(req.method!=='POST')return send(res,405,{error:'USE_POST'},{Allow:'POST'});
    if(!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type']??''))return send(res,415,{error:'JSON_REQUIRED'});
    const accept=req.headers.accept??'';if(!accept.includes('application/json')||!accept.includes('text/event-stream'))return send(res,406,{error:'MCP_ACCEPT_HEADER_REQUIRED'});
    const version=req.headers['mcp-protocol-version'];
    let msg;try{const b=await body(req);msg=b.message;if(validateMessage)await validateMessage(actor,b.raw,req);}catch(e){reason=e.code==='BODY_TOO_LARGE'?'BODY_TOO_LARGE':e.code==='INVALID_JSON'?'INVALID_JSON':'INVALID_REQUEST';return send(res,reason==='BODY_TOO_LARGE'?413:400,{error:reason});}
    if(!RECORD(msg)||msg.jsonrpc!=='2.0'||typeof msg.method!=='string'||(Object.hasOwn(msg,'id')&&typeof msg.id!=='string'&&!Number.isSafeInteger(msg.id))){reason='INVALID_RPC';return send(res,400,{jsonrpc:'2.0',id:null,error:{code:-32600,message:'Invalid Request'}});}
    rpc=['initialize','server/discover','ping','tools/list','tools/call','resources/list','resources/read','notifications/initialized'].includes(msg.method)?msg.method:'other';
    const id=msg.id;
    const meta=RECORD(msg.params)?msg.params._meta:undefined;
    const bodyVersion=RECORD(meta)?meta[MCP_META+'protocolVersion']:undefined;
    const modern=modernProtocol&&(version===MODERN_VERSION||bodyVersion===MODERN_VERSION);
    const supported=modernProtocol?[MODERN_VERSION,...VERSIONS.toReversed()]:VERSIONS;
    const reject=(why,code,message,data)=>{reason=why;return send(res,400,{jsonrpc:'2.0',id:id??null,error:{code,message,...(data?{data}:{})}});};
    if(version&&!supported.includes(version)){
     // A recognized modern version error enables negotiation; do not claim
     // modern support on legacy-only internal transports.
     if(modernProtocol&&typeof version==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(version))return reject('UNSUPPORTED_VERSION',-32022,'Unsupported protocol version',{supported,requested:version});
     return reject('UNSUPPORTED_VERSION',-32020,'Unsupported protocol version');
    }
    if(modern){
     if(version!==MODERN_VERSION||bodyVersion!==MODERN_VERSION||req.headers['mcp-method']!==msg.method)return reject('HEADER_MISMATCH',-32020,'Required protocol or method header does not match request');
     if(!RECORD(meta[MCP_META+'clientCapabilities']))return reject('INVALID_METADATA',-32602,'Client capabilities are required');
     if(msg.method==='tools/call'&&(!RECORD(msg.params)||typeof msg.params.name!=='string'||decodeMcpName(req.headers['mcp-name'])!==msg.params.name))return reject('HEADER_MISMATCH',-32020,'Tool name header does not match request');
     if(RECORD(msg.params)&&(Object.hasOwn(msg.params,'inputResponses')||Object.hasOwn(msg.params,'requestState')))return reject('INVALID_PARAMS',-32602,'Multi-round-trip continuations are not supported');
     if(msg.method==='tools/list'&&Object.hasOwn(msg.params,'cursor'))return reject('INVALID_CURSOR',-32602,'This catalog has no continuation pages');
    }else if(modernProtocol&&bodyVersion!==undefined){return reject('HEADER_MISMATCH',-32020,'Protocol header does not match request metadata');}
    const reply=r=>send(res,200,{jsonrpc:'2.0',id,result:modern?{resultType:'complete',...r,_meta:{...r._meta,[MCP_META+'serverInfo']:SERVER_INFO}}:r});
    const error=(code,message)=>send(res,modern&&code===-32601?404:200,{jsonrpc:'2.0',id:id??null,error:{code,message}});
    if(id===undefined){if(!modern&&msg.method.startsWith('notifications/'))return send(res,202);reason='REQUEST_ID_REQUIRED';return send(res,400,{error:'REQUEST_ID_REQUIRED'});}
    const capability={tools:{listChanged:false},...(binaryDownloadProbe?{resources:{listChanged:false}}:{})};
    switch(msg.method){
     case 'initialize':{if(modern)return error(-32601,'Method not found');const p=msg.params?.protocolVersion;return reply({protocolVersion:VERSIONS.includes(p)?p:VERSIONS.at(-1),capabilities:capability,serverInfo:SERVER_INFO,instructions:INSTRUCTIONS});}
     case 'server/discover':if(!modern)return error(-32601,'Method not found');return reply({supportedVersions:supported,capabilities:capability,instructions:INSTRUCTIONS});
     case 'ping':return reply({});
     case 'resources/list':case 'resources/read':{
      if(!binaryDownloadProbe||!actor.scopes?.has('hosting:read')){reason='UI_RESOURCE_UNAVAILABLE';return error(-32601,'Method not found');}
      const selected=binaryDownloadProbe.resource.uri;
      const staticOnly=selected===STATIC_PROBE_URI;
      if(msg.method==='resources/list')return reply({resources:[{uri:selected,name:staticOnly?'Statische kaartproef':'Hosting Manager Plus downloadproef',mimeType:binaryDownloadProbe.resource.mimeType}]});
      const u=msg.params?.uri;
      if(u!==selected&&(staticOnly||u!==PROBE_URI_LEGACY)){reason='UI_RESOURCE_UNKNOWN';return error(-32602,'Unknown resource');}
      // Clients may retain the old approved resource URI in an app snapshot.
      // Only the exact historical URI is supported, with the same OAuth gate.
      reason=staticOnly?'UI_RESOURCE_STATIC':u===PROBE_URI?'UI_RESOURCE_CURRENT':'UI_RESOURCE_LEGACY';
      return reply({contents:[{...binaryDownloadProbe.resource,uri:u}]});
     }
     case 'tools/list':return reply({tools:toolCatalog});
     case 'tools/call':{
      try{const p=msg.params;need(p&&typeof p.name==='string','INVALID_TOOL_CALL');need(toolCatalog.some(t=>t.name===p.name),'UNKNOWN_OR_DISABLED_TOOL');const data=await invoke(p.name,p.arguments??{},actor);return reply(result(data));}
      catch(e){if(e.code==='INSUFFICIENT_SCOPE')return send(res,403,{error:'INSUFFICIENT_SCOPE'},{'WWW-Authenticate':'Bearer resource_metadata="'+metadata+'", scope="hosting:read hosting:stage", error="insufficient_scope"'});const reason=e instanceof GateError?e.code:'UNVERIFIED_OPERATION_FAILED';return reply({...result({status:'BLOCKED_OR_FAILED',reason,...(reason==='UPSTREAM_HTTP_429'&&Number.isSafeInteger(e.retryAfterMs)?{retry_after_seconds:Math.ceil(e.retryAfterMs/1000)}:{}),...(msg.params?.name==='inspect_attachment'&&e instanceof GateError&&e.attachmentDiagnostic?{attachment_diagnostic:e.attachmentDiagnostic}:{})}),isError:true});}
     }
     default:return error(-32601,'Method not found');
    }
   }finally{active--;}
  }catch{if(!res.headersSent)send(res,500,{error:'REQUEST_FAILED'});else res.end();}
 });
 server.keepAliveTimeout=5000;server.maxConnections=100;return server;
}
// This release authorizes automatic read discovery only on the existing
// central deployment, only for its single explicitly allowed GitHub owner.
// Other deployments and multi-subject configurations retain the explicit
// order policy. The original policy remains authoritative for every write.
export function ownerActiveReadScope({mode,publicUrl,ownerCount,override}){
 need(override===undefined||override==='configured'||override==='all_active','INVALID_READ_ORDER_SCOPE');
 const eligible=mode==='hostinger-oauth'&&publicUrl==='https://ambient-red-salmon-75.hostingersite.com'&&ownerCount===1;
 if(override==='all_active')need(eligible,'ACTIVE_READ_SCOPE_NOT_AUTHORIZED');
 return eligible&&override!=='configured';
}
function envJSON(env,key,defaultValue){const raw=env[key];if(raw===undefined)return defaultValue;return JSON.parse(raw);}
export function configure(env=process.env){
 const publicUrl=env.HMP_PUBLIC_URL;need(typeof publicUrl==='string','PUBLIC_URL_REQUIRED');const u=safeUrl(publicUrl,[new URL(publicUrl).hostname],false);need(u.pathname==='/'&&publicUrl===u.origin,'PUBLIC_URL_MUST_BE_ORIGIN');
 const mode=env.HMP_AUTH_MODE??'standalone';need(['standalone','central-gateway-read-only','hostinger-oauth'].includes(mode),'INVALID_AUTH_MODE');
 const bridge=mode==='central-gateway-read-only',hostingerOAuth=mode==='hostinger-oauth';const issuer=bridge?env.HMP_GATEWAY_ORIGIN:hostingerOAuth?publicUrl:env.HMP_OAUTH_ISSUER;let authentication,ownerCount=0,privateOwner,githubConfig;
 if(bridge){need(env.HMP_ENABLE_LOCAL_WRITES!=='true'&&env.HMP_DURABLE_STATE_CONFIRMED!=='true','CENTRAL_MODE_READ_ONLY');authentication=createBridgeVerifier({issuer,backend:publicUrl,subject:env.HMP_BRIDGE_SUBJECT,kid:env.HMP_BRIDGE_KEY_ID,publicJwk:envJSON(env,'HMP_BRIDGE_PUBLIC_JWK',null)});}
 else if(hostingerOAuth){
  const c=oauthConfig(env,publicUrl);githubConfig=c;ownerCount=c.allowedGithubIds.size;if(ownerCount===1)privateOwner=[...c.allowedGithubIds][0];
  const jwksUrl=new URL('/jwks',publicUrl).href;
  authentication={authenticate:createVerifier({issuer,audience:c.resource,allowedSubjects:[...c.allowedGithubIds],jwksUrl,fetchJwks:async()=>({keys:[c.publicJwk]})})};
 }
 else{const jwksUrl=env.HMP_OAUTH_JWKS_URL;need(typeof issuer==='string'&&typeof jwksUrl==='string','OAUTH_CONFIGURATION_REQUIRED');authentication={authenticate:createVerifier({issuer,audience:new URL('/mcp',publicUrl).href,allowedSubjects:envJSON(env,'HMP_ALLOWED_SUBJECTS',[]),jwksUrl})};}
 const providerOptions={token:env.HMP_HOSTINGER_API_TOKEN,orders:envJSON(env,'HMP_ALLOWED_ORDERS',[]),rateLimit:{until:0}};
 const provider=new HostingerProvider(providerOptions);
 const cdnRows=envJSON(env,'HMP_CDN_PURGE_SITES',[]);
 need(Array.isArray(cdnRows)&&cdnRows.length<=100&&(!cdnRows.length||hostingerOAuth&&ownerCount===1),'INVALID_CDN_PURGE_CONFIG');
 const cdnTargets=new Map();
 for(const row of cdnRows){
  obj(row,['site','order']);const site=domain(row.site);
  need(Number.isSafeInteger(row.order)&&provider.orders.includes(row.order)&&!cdnTargets.has(site),'INVALID_CDN_PURGE_CONFIG');
  cdnTargets.set(site,row.order);
 }
 const readProvider=ownerActiveReadScope({mode,publicUrl,ownerCount,override:env.HMP_READ_ORDER_SCOPE})?new ActiveReadProvider(providerOptions):provider;
 const policies=stagingPolicies(envJSON(env,'HMP_STAGING_POLICIES',[]));if(bridge)need(policies.size===0,'CENTRAL_MODE_NO_STAGING_POLICIES');const downloadHosts=envJSON(env,'HMP_FILE_DOWNLOAD_HOSTS',[]);need(Array.isArray(downloadHosts)&&downloadHosts.length<=30&&downloadHosts.every(h=>typeof h==='string'&&domain(h)===h),'INVALID_DOWNLOAD_HOSTS');
 const bindings=sftpConfig(env);need(!bindings.size||hostingerOAuth,'SFTP_OWNER_OAUTH_REQUIRED');
 const canaryEnabled=hostingerOAuth&&bindings.has(CANARY_SITE)&&env.HMP_SFTP_WRITE_CANARY_APPROVAL===CANARY_APPROVAL;
 const moveCanarySite=env.HMP_SFTP_MOVE_CANARY_SITE??CANARY_SITE;
 const moveCanaryEnabled=hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&bindings.has(moveCanarySite)&&Boolean(approvedMoveCanary(moveCanarySite,env.HMP_SFTP_MOVE_CANARY_APPROVAL));
 const extensionBaselineEnabled=hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&bindings.has(CANARY_SITE)&&env.HMP_STAGING_EXTENSION_BASELINE==='true';
 const sftpStagePolicies=stagingPolicies(envJSON(env,'HMP_SFTP_LIFECYCLE_POLICIES',[]));
 const stageEnabled=hostingerOAuth&&bindings.size>0&&env.HMP_SFTP_LIFECYCLE_DURABLE_CONFIRMED==='true'&&sftpStagePolicies.size>0;
 if(stageEnabled)for(const p of sftpStagePolicies.values()){const b=bindings.get(p.site);need(b&&b.parent!==p.site&&b.parent===p.parent&&b.root===p.root&&p.prefixes.length===1&&p.prefixes[0]==='hmp-file-lifecycle'&&!p.allowCache,'INVALID_SFTP_LIFECYCLE_POLICY');}
 const fixtureNames=envJSON(env,'HMP_SFTP_NATIVE_FIXTURE_SITES',[]);
 need(Array.isArray(fixtureNames)&&fixtureNames.length<=32&&new Set(fixtureNames).size===fixtureNames.length&&(!fixtureNames.length||stageEnabled&&ownerCount===1),'INVALID_NATIVE_FIXTURE_SCOPE');
 const fixtureOnlySites=new Set(fixtureNames);
 for(const site of fixtureOnlySites){domain(site);const b=bindings.get(site);const scope=sftpStagePolicies.get(site);need(b?.parent!==site&&scope?.site===site&&scope.allowCreate,'INVALID_NATIVE_FIXTURE_SCOPE');}
 const wpCacheRows=envJSON(env,'HMP_STAGING_WP_CACHE_SITES',[]);
 need(Array.isArray(wpCacheRows)&&wpCacheRows.length<=1&&(!wpCacheRows.length||stageEnabled&&ownerCount===1),'INVALID_WP_CACHE_SCOPE');
 const wpCacheTargets=new Map();
 for(const row of wpCacheRows){
  obj(row,['site','parent','order','mode']);
  const site=domain(row.site),parent=domain(row.parent),b=bindings.get(site),policy=sftpStagePolicies.get(site);
  need(!wpCacheTargets.has(site)&&site!==parent&&b?.parent===parent&&b.order===row.order&&
   policy?.root===b.root&&fixtureOnlySites.has(site)&&['probe','elementor_css'].includes(row.mode),'INVALID_WP_CACHE_SCOPE');
  wpCacheTargets.set(site,{parent,order:row.order,root:b.root,mode:row.mode});
 }
 let packageDownloadTargets=new Map(),packageCoreButtons=false,packageApprovedCss;
 const packageModeRequested=Boolean(env.HMP_AUTHENTICATED_PACKAGE_SAVE_SITES);
 if(packageModeRequested&&hostingerOAuth&&privateOwner&&publicUrl===PROBE_ORIGIN){
  try{const {targets,coreButtons,approvedCss}=packageSaveSettings(env.HMP_AUTHENTICATED_PACKAGE_SAVE_SITES,bindings,sftpStagePolicies);packageDownloadTargets=targets;packageCoreButtons=coreButtons;packageApprovedCss=approvedCss;}catch(error){if(!(error instanceof GateError))throw error;}
 }
 const rocketTest7Enabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&
  bindings.has('test.concept-webactueel-7.com')&&sftpStagePolicies.has('test.concept-webactueel-7.com')&&env.HMP_TEST7_WP_ROCKET_HOME_PROBE==='true';
 const rocketHomeEnabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&
  bindings.has('test.concept-webactueel-7.com')&&sftpStagePolicies.has('test.concept-webactueel-7.com')&&
  env.HMP_CACHE_LAYER_ACTIONS==='true'&&env.HMP_TEST7_WP_ROCKET_HOME_ACTION==='true'&&!rocketTest7Enabled;
 const sftp=bindings.size?createSftpReader({bindings,packageDownloadTargets,packageCoreButtons,packageApprovedCss,provider:readProvider,canaryEnabled,moveCanaryEnabled,moveCanarySite,extensionBaselineEnabled,wpCacheTargets,rocketTest7Enabled,rocketHomeEnabled}):undefined;
 const zipCanaryEnabled=env.HMP_ZIP_EXTRACTION_CANARY==='true';
 if(zipCanaryEnabled)need(hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&downloadHosts.length>0,'ZIP_CANARY_NOT_AUTHORIZED');
 const zipTextEnabled=hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&downloadHosts.length>0&&env.HMP_ZIP_TEXT_ENTRY_PREVIEW==='true';
 const zipStageEnabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&downloadHosts.length>0&&
  sftpStagePolicies.get(CANARY_SITE)?.allowCreate===true&&env.HMP_CONCEPT4_ZIP_CSS_STAGE==='true';
 const binaryProbeEnabled=env.HMP_BINARY_DOWNLOAD_PROBE==='true';
 const staticCardEnabled=env.HMP_BINARY_DOWNLOAD_PROBE==='static-ui-only';
 const binaryStage=env.HMP_BINARY_DOWNLOAD_STAGING_SITE;
 if(binaryProbeEnabled||staticCardEnabled)need(hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN,'BINARY_PROBE_OWNER_OR_ORIGIN_NOT_AUTHORIZED');
 if(binaryStage!==undefined)need(binaryProbeEnabled&&binaryStage==='test.webactueel.nl'&&fixtureOnlySites.has(binaryStage),'BINARY_PROBE_STAGE_NOT_AUTHORIZED');
 const scopedMoveEligible=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN;
 const moveSites=envJSON(env,'HMP_SCOPED_STAGING_MOVE_SITES',[]);
 need(Array.isArray(moveSites)&&moveSites.length<=32&&new Set(moveSites).size===moveSites.length&&(!moveSites.length||scopedMoveEligible),'INVALID_SCOPED_MOVE_TARGETS');
 const movePolicies=new Map();
 for(const name of moveSites){
  const site=domain(name),p=sftpStagePolicies.get(site),binding=bindings.get(site);
  need(p?.site===site&&p.allowCreate&&p.prefixes.includes('hmp-file-lifecycle')&&binding?.root===p.root&&binding.parent===p.parent&&
    !fixtureOnlySites.has(site),'INVALID_SCOPED_MOVE_TARGETS');
  movePolicies.set(site,p);
 }
 const legacyMove=sftpStagePolicies.get(CANARY_SITE);
 if(scopedMoveEligible&&legacyMove&&env.HMP_CONCEPT4_SCOPED_STAGE_MOVE==='true')movePolicies.set(CANARY_SITE,legacyMove);
 const scopedMoveEnabled=movePolicies.size>0;
 const stagingMoves=scopedMoveEnabled?new StagingMoveStorage({transport:sftp,provider:readProvider,policies:movePolicies,
  stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR,enabled:true}):undefined;
 const canCdnBinding=bindings.get(CANARY_SITE);
 const concept4CdnEnabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&
  sftpStagePolicies.has(CANARY_SITE)&&canCdnBinding?.parent==='concept-webactueel-4.com'&&env.HMP_CONCEPT4_STAGING_CDN_PROBE==='true';
 const concept4CdnProvider=concept4CdnEnabled?new HostingerProvider({...providerOptions,orders:[canCdnBinding.order]}):undefined;
 const cacheLayerEnabled=hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&env.HMP_CACHE_LAYER_ACTIONS==='true';
 const layerStagingCdnProvider=cacheLayerEnabled&&stageEnabled&&sftpStagePolicies.has(CANARY_SITE)&&canCdnBinding?.parent==='concept-webactueel-4.com'
   ?new HostingerProvider({...providerOptions,orders:[canCdnBinding.order]}):undefined;
 const serverCacheBinding=bindings.get(SERVER_CACHE_TEST_SITE);
 const concept8ServerCacheEnabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&
  sftpStagePolicies.has(SERVER_CACHE_TEST_SITE)&&serverCacheBinding?.parent==='concept-webactueel-8.com'&&env.HMP_CONCEPT8_STAGING_SERVER_CACHE_PROBE==='true';
 const concept8ServerCacheProvider=concept8ServerCacheEnabled?new HostingerProvider({...providerOptions,orders:[serverCacheBinding.order]}):undefined;
 const extensionCommentEnabled=stageEnabled&&hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&
  sftpStagePolicies.has(CANARY_SITE)&&env.HMP_STAGING_EXTENSION_COMMENT_CANARY==='true';
 const extensionPolicy=extensionCommentEnabled?stagingPolicies([{...sftpStagePolicies.get(CANARY_SITE),prefixes:Object.keys(EXTENSION_BASELINE_FILES),allowCreate:false,allowCache:false}]):undefined;
 const extensionComments=extensionPolicy?new ExtensionCommentStorage({transport:sftp,provider:readProvider,policies:extensionPolicy,
  stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR,enabled:true}):undefined;
 const cssSite='test.vroomrijscholen.nl', cssTheme='vroom-wordpress-theme';
 const cssBinding=bindings.get(cssSite), cssPolicy=sftpStagePolicies.get(cssSite);
 const cssPath=typeof cssTheme==='string'&&/^[a-z0-9][a-z0-9-]{0,62}$/.test(cssTheme)
  ?'wp-content/themes/'+cssTheme+'/style.css':undefined;
 const cssEnabled=env.HMP_VROOM_STYLE_READ_DISABLED!=='true'&&stageEnabled&&hostingerOAuth&&Boolean(privateOwner)&&
  publicUrl===PROBE_ORIGIN&&cssPath&&cssBinding&&cssBinding.publicDigest===undefined&&cssPolicy&&fixtureOnlySites.has(cssSite)&&
  cssSite==='test.'+cssBinding.parent&&cssPolicy.root===cssBinding.root&&cssPolicy.parent===cssBinding.parent&&
  cssBinding.root==='/home/'+cssBinding.account+'/domains/'+cssBinding.parent+'/public_html/test';
 const exactThemeCss=cssEnabled?new ExactStagingThemeCssStorage({transport:sftp,provider:readProvider,
  policies:stagingPolicies([{...cssPolicy,prefixes:[cssPath],allowCreate:false,allowCache:false}]),
  stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR,enabled:true,
  pin:{site:cssSite,parent:cssBinding.parent,account:cssBinding.account,order:cssBinding.order,root:cssBinding.root,path:cssPath}}):undefined;
 const exactThemeCssWrite=createApprovedThemeCssWriter(exactThemeCss,envJSON(env,'HMP_STAGING_THEME_CSS_WRITE_APPROVAL',null));
 const wpFiles=createStagingWordPressFiles(envJSON(env,'HMP_STAGING_WP_FILE_SITES',[]),{
  enabled:stageEnabled&&hostingerOAuth&&Boolean(privateOwner)&&publicUrl===PROBE_ORIGIN,bindings,policies:sftpStagePolicies,
  orders:provider.orders,transport:sftp,provider:readProvider,stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR});
 const configuredThemeProfiles=configureThemeCopyProfiles(envJSON(env,'HMP_STAGING_THEME_COPY_PROFILES',[]),{
  enabled:stageEnabled&&hostingerOAuth&&Boolean(privateOwner)&&publicUrl===PROBE_ORIGIN&&
    env.HMP_STAGING_THEME_COPY_PROFILES_APPROVED==='true',bindings,policies:sftpStagePolicies,fixtureOnlySites,legacySite:cssSite
 });
 const configuredThemeCopies=createThemeCopyReaders(configuredThemeProfiles,{
  transport:sftp,provider:readProvider,stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR
 });
 const sftpStage=stageEnabled?new SftpStageStorage({transport:sftp,provider:readProvider,policies:sftpStagePolicies,stateDir:env.HMP_SFTP_LIFECYCLE_STATE_DIR,enabled:true,downloadHosts,fixtureOnlySites,vroomCopyEnabled:Boolean(exactThemeCss)&&env.HMP_VROOM_STYLE_COPY_APPROVED==='true',configuredThemeCopySites:new Set(configuredThemeCopies.keys()),binaryFixtureSites:new Set(binaryStage?[binaryStage]:[])}):undefined;
 const signedStage=env.HMP_AUTHENTICATED_CONCEPT4_CSS_SAVE==='true',signedSynthetic=env.HMP_AUTHENTICATED_SAVE_PROBE==='true';
 const authenticatedSaveTool=packageModeRequested?PACKAGE_SAVE_NAME:signedStage?STAGING_SAVE_NAME:SAVE_PROBE_NAME;
 const authenticatedSave=hostingerOAuth&&privateOwner&&publicUrl===PROBE_ORIGIN&&
  (packageModeRequested?!signedStage&&!signedSynthetic&&packageDownloadTargets.size>0:
   signedStage&&!signedSynthetic&&sftp?.configured(CANARY_SITE)||signedSynthetic&&!signedStage)
  ?createAuthenticatedDownloadProbe({owner:privateOwner,origin:publicUrl,githubClientId:githubConfig.clientId,
    resolveGithubSubject:createDownloadGithubSubjectResolver(githubConfig),
    reuseBrowserSession:Boolean(packageApprovedCss)&&env.HMP_AUTHENTICATED_PACKAGE_DOWNLOAD_SESSION==='true',
    ...(signedStage?{readStagingCss:()=>sftp.readConcept4DownloadCss()}: {}),
    ...(packageModeRequested?{packageDownload:{targets:packageDownloadTargets,coreButtons:packageCoreButtons,approvedCss:packageApprovedCss,read:(site,path)=>sftp.readPackageDownloadLicense(site,path)}}:{})}):undefined;
 const privateSyntheticProbe=hostingerOAuth&&privateOwner&&publicUrl===PROBE_ORIGIN&&env.HMP_PRIVATE_SYNTHETIC_BLOB_PROBE==='true'?createPrivateSyntheticProbe(privateOwner):undefined;
 const syntheticLinkProbe=hostingerOAuth&&ownerCount===1&&publicUrl===PROBE_ORIGIN&&env.HMP_SYNTHETIC_PNG_LINK_PROBE==='true'?createSyntheticLinkProbe({origin:publicUrl}):undefined;
 const binaryDownloadProbe=staticCardEnabled?createStaticCardProbe():binaryProbeEnabled?createBinaryDownloadProbe({origin:publicUrl,stagingRead:binaryStage?async()=>(await sftpStage.readBinaryFixture(binaryStage,BINARY_QA_FIXTURE)).data:undefined}):undefined;
 const storage=new ScopedStorage({provider,policies,stateDir:env.HMP_PRIVATE_STATE_DIR,enabled:env.HMP_ENABLE_LOCAL_WRITES==='true'&&env.HMP_DURABLE_STATE_CONFIRMED==='true',downloadHosts});
 return {publicUrl,issuer,...authentication,binaryDownloadProbe,syntheticLinkProbe,authenticatedSave,invoke:handler({provider:readProvider,storage,policies,sftp,sftpStage,extensionComments,exactThemeCss,exactThemeCssOwner:privateOwner,exactThemeCssWrite,wpFiles,configuredThemeCopies,stagingMoves,concept4CdnProvider,concept8ServerCacheProvider,layerStagingCdnProvider,cacheLayerEnabled,cdnTargets,wpCacheTargets,cdnProvider:provider,binaryDownloadProbe,syntheticLinkProbe,privateSyntheticProbe,authenticatedSave,authenticatedSaveTool,zipCanaryEnabled,zipTextEnabled,zipStageEnabled}),ready:true,oauthEnabled:hostingerOAuth,...(bridge?{toolCatalog:TOOLS.filter(t=>BRIDGE_TOOLS.includes(t.name)),protectedMetadata:false}:{toolCatalog:TOOLS.filter(t=>(wpFiles||!WP_FILE_TOOLS.includes(t.name))&&(canaryEnabled||t.name!=='run_sftp_write_canary')&&(moveCanaryEnabled||t.name!=='run_sftp_move_canary')&&(stageEnabled||!t.name.startsWith('prepare_sftp_stage_'))&&(cdnTargets.size>0||t.name!=='clear_site_cdn')&&(binaryProbeEnabled||staticCardEnabled||t.name!==PROBE_NAME)&&(syntheticLinkProbe||t.name!==LINK_PROBE_NAME)&&(privateSyntheticProbe||t.name!==PRIVATE_PROBE_NAME)&&((t.name!==SAVE_PROBE_NAME&&t.name!==STAGING_SAVE_NAME&&t.name!==PACKAGE_SAVE_NAME)||(authenticatedSave&&t.name===authenticatedSaveTool))&&(zipCanaryEnabled||t.name!==ZIP_CANARY_TOOL)&&(zipTextEnabled||t.name!==ZIP_TEXT_TOOL)&&(zipStageEnabled||t.name!==ZIP_STAGE_TOOL)&&(extensionBaselineEnabled||t.name!==EXTENSION_BASELINE_TOOL)&&(extensionCommentEnabled||!EXTENSION_COMMENT_TOOLS.includes(t.name))&&(exactThemeCss||configuredThemeCopies.size>0||!EXACT_THEME_CSS_TOOLS.includes(t.name))&&(configuredThemeCopies.size>0||t.name!==CONFIGURED_COPY_TOOL)&&(sftpStage?.vroomCopyEnabled||t.name!==VROOM_COPY_TOOL)&&(concept4CdnEnabled||t.name!==STAGING_CDN_TOOL)&&(concept8ServerCacheEnabled||t.name!==STAGING_SERVER_CACHE_TOOL)&&(rocketTest7Enabled||t.name!==ROCKET_TEST7_TOOL)&&(cacheLayerEnabled||t.name!==LAYER_TOOL)&&(scopedMoveEnabled||!SCOPED_MOVE_TOOLS.includes(t.name))).map(t=>staticCardEnabled&&t.name===PROBE_NAME?staticCardTool(t):packageApprovedCss&&t.name===PACKAGE_SAVE_NAME?{...t,description:'Privately download one explicitly approved, integrity-pinned core CSS file from the configured staging site. No writes.',inputSchema:object({site,path:rel})}:t)})};
}
export function startServer(env=process.env){
 let options;try{options=configure(env);}catch{ // A partially configured service exposes no tools or provider access.
  const fallback=env.HMP_PUBLIC_URL;let origin='https://setup.invalid';try{if(fallback)origin=new URL(fallback).origin;}catch{}
  options={publicUrl:origin,ready:false,authenticate:async()=>{throw new GateError('SETUP_REQUIRED');},invoke:async()=>{throw new GateError('SETUP_REQUIRED');}};
 }
 const port=Number(env.PORT??3000);need(Number.isInteger(port)&&port>0&&port<=65535,'INVALID_PORT');
 const listen=next=>createServer(next).listen(port,'0.0.0.0',()=>console.log('Hostinger Manager Plus '+VERSION+' '+(next.ready?'configured':'setup_required')));
 if(!options.oauthEnabled)return listen(options);
 return createOAuthIssuer({env,publicUrl:options.publicUrl}).then(oauth=>{
  const server=listen({...options,oauthHandler:oauth.handle,modernProtocol:true,diagnostic:message=>console.log(message)});server.once('close',()=>oauth.close().catch(()=>{}));return server;
 }).catch(()=>listen({...options,ready:false,authenticate:async()=>{throw new GateError('SETUP_REQUIRED');},invoke:async()=>{throw new GateError('SETUP_REQUIRED');}}));
}

// Preserve direct CLI use; Hostinger uses the dedicated import-safe entry.
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)startServer();
