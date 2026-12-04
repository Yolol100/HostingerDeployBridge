import {need,obj,domain} from './security.mjs';
import {ScopedStorage} from './core.mjs';
import {createProductionTransport} from './production-transport.mjs';
import {createOfficialApprovalVerifier} from './official-site-writes.mjs';
import {createDurableApprovalLedger} from './production-approval-ledger.mjs';

const str={type:'string'},site={type:'string',description:'Exact explicitly approved WordPress website.'},rel={type:'string',description:'Site-relative path.'};
const object=(properties,required=Object.keys(properties))=>({type:'object',properties,required,additionalProperties:false});
function tool(name,title,description,inputSchema,write=false,destructive=false,extra={}){
  const securitySchemes=[{type:'oauth2',scopes:['hosting:read','hosting:production']}];
  return {name,title,description,inputSchema,securitySchemes,annotations:{readOnlyHint:!write,destructiveHint:destructive,idempotentHint:!write,openWorldHint:true},_meta:{securitySchemes,...extra}};
}
const target=object({site,path:rel});
const planFields={site,path:rel,plan_id:str,approval_sha256:str,destination:rel};
const planRequired=['site','path','plan_id','approval_sha256'];
const filePlan=object(planFields,planRequired),directoryPlan=object({site,path:rel,plan_id:str,approval_sha256:str});
const fileApproval=object({...planFields,receipt:str},[...planRequired,'receipt']);
const dirApproval=object({...directoryPlan.properties,receipt:str});
const file=object({download_url:str,file_id:str,mime_type:str,file_name:str},['download_url','file_id']);
export const PRODUCTION_FILE_TOOLS=Object.freeze([
 tool('production_preflight','Verify authorized production filesystem','Check the exact configured site and file. No website change; preflight alone is not verified write access.',target),
 tool('production_state_probe_begin','Create private state persistence marker','Write a bounded private marker outside website files. No website mutation; does not verify durability.',target,true),
 tool('production_state_probe_verify','Verify private state persistence marker','Check the exact marker in a different worker instance after a controlled restart. Does not establish shared-replica storage, lease or website write access.',object({site,path:rel,probe_id:str,probe_sha256:str})),
 tool('production_read_exact_text','Read exact production text','Read original UTF-8 bytes and digest from an authorized worker.',target),
 tool('production_inspect_directory','Inspect production directory','Read empty-directory state and exact baseline digest.',target),
 tool('production_prepare_attachment','Prepare production attachment','Prepare a private verified plan for creation or replacement; does not write website files.',object({site,path:rel,operation:{type:'string',enum:['create','replace']},file}),true,false,{'openai/fileParams':['file']}),
 tool('production_prepare_text','Prepare production text change','Prepare replacement against original SHA-256.',object({site,path:rel,expected_sha256:str,text:str}),true),
 tool('production_prepare_delete','Prepare production file deletion','Prepare exact private backup and deletion plan; no website write.',object({site,path:rel,expected_sha256:str}),true),
 tool('production_prepare_move','Prepare production rename or move','Plan exact source and new destination, without overwriting.',object({site,path:rel,destination:rel,expected_sha256:str}),true),
 tool('production_prepare_directory','Prepare production directory change','Prepare mkdir or empty-directory rmdir. Null expected digest only for creation.',object({site,path:rel,operation:{type:'string',enum:['mkdir','rmdir']},expected_sha256:{type:['string','null']}}),true),
 tool('production_file_plan_status','Read production file plan status','Inspect exact plan state; reconcile uncertain outcomes before any further action.',filePlan),
 tool('production_directory_plan_status','Read production directory plan status','Inspect exact directory plan state.',directoryPlan),
 tool('production_apply_file_plan','Apply independently approved production file plan','Requires a separate signed owner approval for the exact plan. Never retry uncertain execution.',fileApproval,true,true),
 tool('production_rollback_file_plan','Restore independently approved production file plan','Restore verified original state with a separate rollback approval.',fileApproval,true,true),
 tool('production_apply_directory_plan','Apply independently approved directory plan','Requires a signed owner approval for the exact directory plan.',dirApproval,true,true),
 tool('production_rollback_directory_plan','Restore independently approved directory plan','Requires a separate signed rollback approval.',dirApproval,true,true)
]);
const changePlan=object({schema:{type:'integer',const:1},id:str,subject_sha256:str,site,action:str,input:{type:'object'},target_sha256:str,before:{type:'object'},after:{type:['object','null']},created_at:{type:'integer'},expires_at:{type:'integer'}});
export const OFFICIAL_WRITE_TOOLS=Object.freeze([
 tool('official_prepare_site_change','Prepare official WordPress change','Create an exact baseline-bound plan through the official engine; no provider mutation. Only reviewed actions are accepted.',object({site,action:{type:'string',enum:['maintenance','object_cache','llmstxt','plugin_activate','plugin_deactivate','theme_activate','litespeed_purge','hosting_settings','hosting_cache_purge']},input:{type:'object'}}),true),
 tool('official_inspect_site_change','Inspect official WordPress change','Check current provider state; does not prove which actor made a change.',object({plan:changePlan,approval_sha256:str})),
 tool('official_apply_site_change','Apply independently approved official change','Requires a separate signed owner receipt. Queued jobs and acknowledgement-only responses are not verified changes.',object({plan:changePlan,approval_sha256:str,receipt:str}),true,true)
]);
const parse=(env,key,fallback)=>env[key]===undefined?fallback:JSON.parse(env[key]);
const on=(env,key)=>{need(env[key]===undefined||env[key]==='true'||env[key]==='false','INVALID_PRODUCTION_FEATURE_FLAG');return env[key]==='true'};
function registry(rows,allowedSubjects,withEndpoint){
  need(Array.isArray(rows)&&rows.length>=1&&rows.length<=1000,'INVALID_PRODUCTION_SITE_REGISTRY');
  const seen=new Set();
  for(const row of rows){
    obj(row,withEndpoint?['site','endpoint','subjects']:['site','subjects']);domain(row.site);
    need(!seen.has(row.site)&&Array.isArray(row.subjects)&&row.subjects.length>=1&&new Set(row.subjects).size===row.subjects.length&&row.subjects.every(s=>allowedSubjects.has(s)),'INVALID_PRODUCTION_SITE_REGISTRY');
    seen.add(row.site);
  }
  return rows;
}
export function configureProductionFeatures({env,publicUrl,hostingerOAuth,oauth,provider,officialEnabled}){
  const authorization=on(env,'HMP_PRODUCTION_AUTH_ENABLED'),files=on(env,'HMP_PRODUCTION_FILES_ENABLED'),officialWrites=on(env,'HMP_OFFICIAL_WRITE_ENABLED');
  need(authorization===(files||officialWrites),'PRODUCTION_FEATURE_AUTHORIZATION_MISMATCH');
  if(!authorization)return {files:null,writeOptions:null,tools:[],scopeEnabled:false};
  need(hostingerOAuth&&oauth?.allowedGithubIds instanceof Set,'PRODUCTION_DIRECT_OAUTH_REQUIRED');
  let transport=null,writeOptions=null;
  if(files){
    const routes=registry(parse(env,'HMP_PRODUCTION_ROUTES',[]),oauth.allowedGithubIds,true);
    const privateJwk=parse(env,'HMP_WORKER_SIGNING_PRIVATE_JWK',null);
    need(privateJwk?.n&&privateJwk.n!==oauth.publicJwk.n,'WORKER_KEY_MUST_BE_SEPARATE');
    transport=createProductionTransport({issuer:publicUrl+'/',privateJwk,kid:env.HMP_WORKER_SIGNING_KEY_ID,routes});
  }
  if(officialWrites){
    need(officialEnabled&&env.HMP_DURABLE_STATE_CONFIRMED==='true','OFFICIAL_WRITE_DURABLE_STATE_REQUIRED');
    const sites=registry(parse(env,'HMP_OFFICIAL_WRITE_SITES',[]),oauth.allowedGithubIds,false);
    const allowed=new Map(sites.map(row=>[row.site,new Set(row.subjects)]));
    const publicJwk=parse(env,'HMP_OFFICIAL_APPROVAL_PUBLIC_JWK',null);
    need(publicJwk?.n&&publicJwk.n!==oauth.publicJwk.n&&(!files||publicJwk.n!==parse(env,'HMP_WORKER_SIGNING_PRIVATE_JWK',null)?.n),'APPROVAL_KEY_MUST_BE_SEPARATE');
    const storage=new ScopedStorage({provider,policies:new Map(),stateDir:env.HMP_OFFICIAL_APPROVAL_STATE_DIR,enabled:true});
    const consume=createDurableApprovalLedger({storage,namespace:'official'});
    const authorizeApproval=createOfficialApprovalVerifier({issuer:env.HMP_OFFICIAL_APPROVAL_ISSUER,audience:new URL('/mcp',publicUrl).href,publicJwk,kid:env.HMP_OFFICIAL_APPROVAL_KEY_ID,consume});
    writeOptions={authorizeApproval,authorizeSite:({site,subject})=>allowed.get(site)?.has(subject)===true};
  }
  return {files:transport,writeOptions,tools:[...(transport?PRODUCTION_FILE_TOOLS:[]),...(writeOptions?OFFICIAL_WRITE_TOOLS:[])],scopeEnabled:true};
}
