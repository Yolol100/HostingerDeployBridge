import { GateError } from './security.mjs';

const need=(ok,code)=>{if(!ok)throw new GateError(code)};
const obj=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const text=(v,max=128)=>{need(typeof v==='string'&&v.length>0&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v),'INVALID_SITE_READ_RESPONSE');return v};
const flag=v=>{need(typeof v==='boolean','INVALID_SITE_READ_RESPONSE');return v};
const count=(v,max=10000)=>{need(Array.isArray(v)&&v.length<=max,'INVALID_SITE_READ_RESPONSE');return v.length};
const numeric=(v,max=10000000)=>{need(Number.isSafeInteger(v)&&v>=0&&v<=max,'INVALID_SITE_READ_RESPONSE');return v};
const version=v=>{need(typeof v==='string'&&/^[0-9][A-Za-z0-9._+-]{0,63}$/.test(v),'INVALID_SITE_READ_RESPONSE');return v};
const readStatus=v=>{need(obj(v),'INVALID_SITE_READ_RESPONSE');return {status:text(v.status,64)}};
const phpOptions=['allow_url_fopen','display_errors','error_reporting','expose_php','file_uploads','log_errors','max_execution_time','max_input_time','max_input_vars','memory_limit','post_max_size','upload_max_filesize','session.cookie_secure','session.use_strict_mode','session.cookie_samesite','session.cookie_httponly','session.cookie_lifetime'];
function php(v){
  need(obj(v)&&obj(v.php_versions?.supported)&&obj(v.options)&&obj(v.extensions),'INVALID_PHP_CONFIGURATION');
  const options=Object.create(null);
  for(const name of phpOptions){
    if(!Object.hasOwn(v.options,name))continue;
    const entry=v.options[name];need(obj(entry),'INVALID_PHP_CONFIGURATION');
    const values=Object.create(null);
    for(const key of ['type','value','default','max','range']){
      if(entry[key]===undefined||entry[key]===null)continue;
      need(typeof entry[key]==='string'||typeof entry[key]==='boolean'||typeof entry[key]==='number','INVALID_PHP_CONFIGURATION');
      values[key]=typeof entry[key]==='string'?text(entry[key],256):entry[key];
    }
    options[name]=values;
  }
  const extensions=Object.create(null),entries=Object.entries(v.extensions);
  need(entries.length<=1000,'INVALID_PHP_CONFIGURATION');
  for(const [name,entry] of entries){
    need(/^[A-Za-z0-9_.-]{1,64}$/.test(name)&&obj(entry),'INVALID_PHP_CONFIGURATION');
    extensions[name]=text(entry.state,64);
  }
  const supported=Object.keys(v.php_versions.supported);need(supported.length<=100,'INVALID_PHP_CONFIGURATION');
  return {php_version:version(v.php_version),php_version_full:version(v.php_version_full),supported_versions:supported.map(version),options,extensions,output_scope:'selected non-secret configuration'};
}
// A finite reviewed list, never caller-supplied upstream routes or identities.
// Responses are projected; raw secrets, environment variables, internal paths,
// repository clone URLs, redirect URLs, and download links are not returned.
export const SITE_READS=Object.freeze({
  wordpress_installations_list_core_updates:{name:'wordpress_installations_list-core-updates',scope:'installation',shape:v=>{count(v,100);return {updates:v.map(x=>{need(obj(x),'INVALID_SITE_READ_RESPONSE');return {version:version(x.version),type:text(x.type,64)}})}}},
  wordpress_litespeed_cache:{name:'wordpress_litespeed-cache_show-lite-speed-status',scope:'installation',shape:v=>{need(obj(v),'INVALID_SITE_READ_RESPONSE');return {is_installed:flag(v.is_installed),is_active:flag(v.is_active)}}},
  wordpress_maintenance:{name:'wordpress_maintenance_show-status',scope:'installation',shape:readStatus},
  wordpress_object_cache:{name:'wordpress_object-cache_show-memcached-status',scope:'installation',shape:readStatus},
  hosting_php_configuration:{name:'hosting_php_get',scope:'site',shape:php},
  hosting_redirects_summary:{name:'hosting_redirects_list-website',scope:'site',summary:true,params:{page:1,per_page:100},shape:v=>{need(obj(v)&&obj(v.meta)&&v.meta.current_page===1,'INVALID_SITE_READ_RESPONSE');const returned=count(v.data,100),total=numeric(v.meta.total);need(returned<=total,'INVALID_SITE_READ_RESPONSE');return {total,returned,details_omitted:true}}},
  hosting_git_summary:{name:'hosting_git_list-website-repositories',scope:'site',summary:true,shape:v=>({total:count(v),details_omitted:true})}
});
export function reviewedSitePolicies(operations){
  return Object.entries(SITE_READS).filter(([,policy])=>{
    const op=operations.find(x=>x.name===policy.name);
    if(!op||op.hidden||op.internal||op.annotations?.readOnlyHint!==true||op.annotations?.destructiveHint!==false)return false;
    const keys=policy.scope==='installation'?['software','username']:['domain','username'];
    const schema=op.inputSchema;
    return schema?.type==='object'&&Array.isArray(schema.required)&&JSON.stringify([...schema.required].sort())===JSON.stringify(keys)&&keys.every(k=>schema.properties?.[k]?.type==='string')&&Object.keys(policy.params??{}).every(k=>schema.properties?.[k]?.type==='integer');
  });
}
export async function invokeReviewedSiteRead({action,site,enabled,resolveSite,resolveInstallation,run}){
  need(typeof action==='string'&&Object.hasOwn(SITE_READS,action),'UNKNOWN_OR_DISABLED_OPERATION');
  const policy=SITE_READS[action];
  need(enabled.includes(policy.name),'SITE_READ_POLICY_NOT_AVAILABLE');
  const target=await resolveSite(site);
  const identity=policy.scope==='installation'?await resolveInstallation(target):{username:target.username,domain:target.site};
  const data=await run(policy.name,{...identity,...policy.params});
  return {site:target.site,operation:policy.name,coverage:policy.summary?'summary_only':'projected_read',data:policy.shape(data),source:'official_hostinger_mcp',write_access_verified:false};
}
