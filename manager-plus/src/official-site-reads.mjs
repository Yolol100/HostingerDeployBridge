import { GateError, relative, DOMAIN } from './security.mjs';
import {isIP} from 'node:net';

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
      values[key]=typeof entry[key]==='string'?(entry[key]===''?'':text(entry[key],256)):entry[key];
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
const schema=(required,properties)=>({required,properties});
const pagination=schema(['username'],{username:'string',domain:'string',is_assigned:'boolean',page:'integer',per_page:'integer'});
const databaseShape=(v,{target,page})=>{
  need(obj(v)&&obj(v.meta)&&v.meta.current_page===page,'INVALID_DATABASE_PAGE');
  const total=numeric(v.meta.total),returned=count(v.data,100);
  need(returned+(page-1)*100<=total||returned===0&&total<=(page-1)*100,'INVALID_DATABASE_PAGE');
  const databases=v.data.map(row=>{
    need(obj(row)&&row.domain===target.site,'DATABASE_SCOPE_MISMATCH');
    const usage=row.disk_usage_mb,limit=row.max_size_mb;
    need(typeof usage==='number'&&Number.isFinite(usage)&&usage>=0&&typeof limit==='number'&&Number.isFinite(limit)&&limit>=0,'INVALID_DATABASE_PAGE');
    return {name:text(row.name,128),disk_usage_mb:usage,max_size_mb:limit};
  });
  need(new Set(databases.map(x=>x.name)).size===databases.length,'AMBIGUOUS_DATABASE_INVENTORY');
  return {databases,total,page,next_page:page*100<total?page+1:null};
};
const planShape=(v,{target})=>{
  need(obj(v)&&obj(v.meta)&&v.meta.current_page===1&&v.meta.total===1&&Array.isArray(v.data)&&v.data.length===1,'ORDER_SCOPE_MISMATCH');
  const row=v.data[0];need(obj(row)&&row.id===target.order&&obj(row.plan),'ORDER_SCOPE_MISMATCH');
  return {plan:text(row.plan.name),status:text(row.status,64)};
};
const datacenters=v=>{count(v,100);return {datacenters:v.map(x=>{need(obj(x),'INVALID_SITE_READ_RESPONSE');return {title:text(x.title),code:text(x.code,64)}})}};
const domainShape=(v,{target})=>{
  need(obj(v)&&v.domain===target.site,'DOMAIN_SCOPE_MISMATCH');
  const result={domain:target.site,status:text(v.status,64)};
  for(const k of ['is_privacy_protection_allowed','is_privacy_protected','is_lockable','is_locked','is_grace_period','is_redemption_period','is_renewable'])if(v[k]!==undefined)result[k]=flag(v[k]);
  for(const k of ['registered_at','expires_at','grace_period_ends_at','redemption_period_ends_at'])if(v[k]!=null&&v[k]!=='')result[k]=text(v[k],128);
  if(obj(v.name_servers)){
    const entries=Object.entries(v.name_servers);need(entries.length<=20,'INVALID_DOMAIN_RESPONSE');
    result.name_servers=entries.filter(([,value])=>typeof value==='string'&&value.length>0).map(([,value])=>text(value,253));
  }
  return result;
};
const dnsShape=v=>{
  count(v,10000);
  return {records:v.map(x=>{
    need(obj(x),'INVALID_DNS_RESPONSE');const type=text(x.type,32);need(/^[A-Z0-9]+$/.test(type),'INVALID_DNS_RESPONSE');
    count(x.records,1000);
    const publicValues=['A','AAAA','CNAME','MX','NS','CAA','SRV','PTR','HTTPS','SVCB'].includes(type);
    return {name:text(x.name,253),type,ttl:numeric(x.ttl,2147483647),records:x.records.map(record=>{need(obj(record)&&typeof record.content==='string','INVALID_DNS_RESPONSE');return {content:publicValues?text(record.content,2048):null,content_omitted:!publicValues,is_disabled:flag(record.is_disabled)}})};
  })};
};
const snapshotId=v=>{need(Number.isSafeInteger(v)&&v>0,'INVALID_DNS_SNAPSHOT_ID');return v};
const snapshotDate=v=>{need(typeof v==='string'&&v.length>=10&&v.length<=64&&/^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.+Z-]+)?$/.test(v)&&Number.isFinite(Date.parse(v)),'INVALID_DNS_SNAPSHOT_DATE');return v};
function snapshotList(v){
  count(v,10000);const seen=new Set();
  return {snapshots:v.map(row=>{
    need(obj(row),'INVALID_DNS_SNAPSHOT_RESPONSE');
    const id=snapshotId(row.id);need(!seen.has(id),'AMBIGUOUS_DNS_SNAPSHOT');seen.add(id);
    return {id,created_at:snapshotDate(row.created_at)};
  })};
}
function snapshotDetail(v,{snapshot}){
  need(obj(v)&&obj(snapshot)&&v.id===snapshot.id&&snapshotDate(v.created_at)===snapshot.created_at,'DNS_SNAPSHOT_SCOPE_MISMATCH');
  return {id:snapshot.id,created_at:snapshot.created_at,...dnsShape(v.snapshot)};
}
const safeRelative=(v,allowEmpty=false)=>{try{return relative(v,allowEmpty)}catch{throw new GateError('INVALID_SITE_RELATIVE_PATH')}};
const isExcluded=(value,roots)=>roots.some(root=>value===root||value.startsWith(root+'/'));
const fileListShape=(v,{directory,full,offset,excludedRoots=[]})=>{
  need(obj(v)&&v.path===full&&v.offset===offset,'FILE_LIST_SCOPE_MISMATCH');
  const total=numeric(v.total_items),returned=count(v.items,100);
  need(offset+returned<=total||returned===0&&offset>=total,'INVALID_FILE_PAGE');
  const items=[],seen=new Set();let filtered=0;
  for(const item of v.items){
    need(obj(item)&&typeof item.name==='string'&&item.name.length<=255&&!item.name.includes('/')&&!item.name.includes('\\')&&typeof item.path==='string','FILE_LIST_SCOPE_MISMATCH');
    const name=item.name,fullItem=[full,name].filter(Boolean).join('/');
    need(item.path===name||item.path===fullItem,'FILE_LIST_SCOPE_MISMATCH');
    need(!seen.has(name),'AMBIGUOUS_FILE_LIST');seen.add(name);
    if(!['file','directory'].includes(item.type)){filtered++;continue}
    const path=[directory,name].filter(Boolean).join('/');
    try{relative(path)}catch{filtered++;continue}
    if(isExcluded(path,excludedRoots)){filtered++;continue}
    const size=item.size_bytes;
    need(size==null||Number.isSafeInteger(size)&&size>=0,'INVALID_FILE_PAGE');
    items.push({name,path,type:item.type,size_bytes:size??null});
  }
  return {directory,offset,total,returned,filtered,items,next_offset:offset+returned<total&&returned>0?offset+returned:null};
};
const nullableFlag=v=>v===null?null:flag(v);
const aiOptions=v=>{
  need(obj(v)&&Object.hasOwn(v,'is_llmstxt_enabled')&&Object.hasOwn(v,'is_web2agent_enabled'),'INVALID_SITE_READ_RESPONSE');
  return {is_llmstxt_enabled:nullableFlag(v.is_llmstxt_enabled),is_web2agent_enabled:nullableFlag(v.is_web2agent_enabled)};
};
const catalogItems=rows=>{
  count(rows,1000);
  return rows.map(row=>{
    need(obj(row),'INVALID_SITE_READ_RESPONSE');
    return {slug:text(row.slug),title:text(row.title,256),is_plan_upgrade_needed:flag(row.is_plan_upgrade_needed)};
  });
};
const suggestedPlugins=v=>{
  count(v,100);
  return {groups:v.map(row=>{
    need(obj(row),'INVALID_SITE_READ_RESPONSE');
    return {website_type:text(row.website_type,64),plugins:catalogItems(row.plugins)};
  })};
};
const section=(v,shape,allowNull=false)=>{
  if(v===null&&allowNull)return {available:false,reason:'NOT_REPORTED'};
  need(obj(v),'INVALID_SITE_READ_RESPONSE');
  if(Object.hasOwn(v,'error'))return {available:false,reason:'PROVIDER_SECTION_UNAVAILABLE'};
  return {available:true,...shape(v)};
};
const websiteSettings=(v,{target})=>{
  need(obj(v)&&v.domain===target.site,'DOMAIN_SCOPE_MISMATCH');
  return {
    ssl:section(v.ssl,x=>{
      const r={status:text(x.status,64)};
      for(const k of ['is_lifetime','is_https_redirect_enabled'])if(Object.hasOwn(x,k))r[k]=nullableFlag(x[k]);
      for(const k of ['provider','expires_at'])if(Object.hasOwn(x,k))r[k]=x[k]===null?null:text(x[k],128);
      return r;
    }),
    cdn:section(v.cdn,x=>({is_enabled:flag(x.is_enabled)})),
    cache:section(v.cache,x=>({is_enabled:flag(x.is_enabled),is_cacheless_mode_enabled:flag(x.is_cacheless_mode_enabled)}),true)
  };
};
function domainSection(v,shape){
  if(obj(v)&&Object.hasOwn(v,'error'))return {available:false,reason:'PROVIDER_SECTION_UNAVAILABLE'};
  count(v,1000);return {available:true,items:v.map(shape)};
}
const websiteDomains=(v,{target})=>{
  need(obj(v)&&v.domain===target.site,'DOMAIN_SCOPE_MISMATCH');
  return {
    parked:domainSection(v.parked,x=>{
      need(obj(x)&&typeof x.domain==='string'&&(x.type==='domain'&&DOMAIN.test(x.domain)||x.type==='ip'&&isIP(x.domain)!==0),'INVALID_SITE_READ_RESPONSE');
      return {domain:x.domain,type:x.type};
    }),
    subdomains:domainSection(v.subdomains,x=>{
      need(obj(x)&&typeof x.domain==='string'&&DOMAIN.test(x.domain)&&x.domain.endsWith('.'+target.site),'DOMAIN_SCOPE_MISMATCH');
      return {domain:x.domain};
    })
  };
};
const cronSummary=(v,{target})=>{
  count(v,10000);
  need(v.every(row=>obj(row)&&row.username===target.username),'ACCOUNT_SCOPE_MISMATCH');
  return {scope:'hosting_account',total:v.length,commands_omitted:true};
};
const setupStatus=(v,{target})=>{
  count(v,1000);
  return {window_hours:24,readiness_proven:false,setups:v.map(row=>{
    need(obj(row)&&row.domain===target.site&&(row.order_id===undefined||row.order_id===target.order),'SETUP_SCOPE_MISMATCH');
    need(['running','completed','failed'].includes(row.status),'INVALID_SETUP_STATUS');
    return {status:row.status};
  })};
};
const installationValidity=(v,{installation})=>{
  need(Array.isArray(v)&&v.length===1&&obj(v[0])&&v[0].software_id===installation.software,'INSTALLATION_SCOPE_MISMATCH');
  return {is_valid:flag(v[0].is_valid),force_refresh:false};
};
const propagationShape=(v,{target,recordType})=>{
  need(obj(v)&&obj(v.authoritative)&&typeof v.authoritative.zone==='string'&&DOMAIN.test(v.authoritative.zone)&&(target.site===v.authoritative.zone||target.site.endsWith('.'+v.authoritative.zone)),'DNS_SCOPE_MISMATCH');
  const family=recordType==='A'?4:6;
  function records(values){
    count(values,1000);need(values.every(x=>typeof x==='string'&&isIP(x)===family),'INVALID_DNS_RESPONSE');return values;
  }
  count(v.authoritative.nameservers,100);count(v.vantage_points,200);
  const auth=v.authoritative.nameservers.map(row=>{
    need(obj(row),'INVALID_DNS_RESPONSE');
    return {records:records(row.records),ttl:numeric(row.ttl,2147483647)};
  });
  const points=v.vantage_points.map(row=>{
    need(obj(row),'INVALID_DNS_RESPONSE');
    return {has_records:records(row.records).length>0,is_propagated:flag(row.is_propagated)};
  });
  const hasRecords=auth.some(x=>x.records.length>0);
  return {record_type:recordType,authoritative_zone:v.authoritative.zone,authoritative_records:[...new Set(auth.flatMap(x=>x.records))].sort(),nameservers_checked:auth.length,ttl_seconds:auth.map(x=>x.ttl),vantage_points_checked:points.length,vantage_points_propagated:points.filter(x=>x.is_propagated).length,vantage_points_with_records:points.filter(x=>x.has_records).length,all_reported_propagated:hasRecords&&points.length>0&&points.every(x=>x.is_propagated&&x.has_records),website_availability_verified:false};
};
const pluginSearchShape=(v,{query})=>{
  count(v,1000);
  const results=v.map(row=>{
    need(obj(row)&&typeof row.slug==='string'&&/^[a-z0-9][a-z0-9_-]{0,127}$/.test(row.slug),'INVALID_PLUGIN_DIRECTORY_RESPONSE');
    return {slug:row.slug,title:text(row.title,256)};
  });
  need(new Set(results.map(x=>x.slug)).size===results.length,'AMBIGUOUS_PLUGIN_DIRECTORY_RESPONSE');
  return {query,results,scope:'public_wordpress_directory',installation_status_verified:false};
};
// A finite reviewed list, never caller-supplied upstream routes or identities.
// Responses are projected; raw secrets, environment variables, internal paths,
// repository clone URLs, redirect URLs, and download links are not returned.
export const SITE_READS=Object.freeze({
  wordpress_installations_list_core_updates:{name:'wordpress_installations_list-core-updates',scope:'installation',shape:v=>{count(v,100);return {updates:v.map(x=>{need(obj(x),'INVALID_SITE_READ_RESPONSE');return {version:version(x.version),type:text(x.type,64)}})}}},
  wordpress_installation_validity:{name:'wordpress_installations_check-if-are-valid',scope:'installation_validity',schema:schema(['username','software_ids'],{username:'string',software_ids:'array',force:'boolean'}),shape:installationValidity},
  wordpress_plugin_search:{name:'wordpress_plugins_search',scope:'plugin_search',schema:schema(['search'],{search:'string'}),shape:pluginSearchShape},
  dns_propagation:{name:'dns_propagation_check-record',scope:'site_dns',schema:schema(['domain','type'],{domain:'string',type:'string'}),shape:propagationShape},
  wordpress_litespeed_cache:{name:'wordpress_litespeed-cache_show-lite-speed-status',scope:'installation',shape:v=>{need(obj(v),'INVALID_SITE_READ_RESPONSE');return {is_installed:flag(v.is_installed),is_active:flag(v.is_active)}}},
  wordpress_ai_options:{name:'wordpress_ai-tools_show-option-status',scope:'installation',shape:aiOptions},
  wordpress_recommended_plugins:{name:'wordpress_plugins_list',scope:'installation',shape:v=>({plugins:catalogItems(v)})},
  wordpress_suggested_plugins:{name:'wordpress_plugins_list-suggested',scope:'order',schema:schema([],{order_id:'integer'}),shape:suggestedPlugins},
  wordpress_available_themes:{name:'wordpress_themes_list',scope:'order',schema:schema([],{order_id:'integer'}),shape:v=>({themes:catalogItems(v)})},
  wordpress_maintenance:{name:'wordpress_maintenance_show-status',scope:'installation',shape:readStatus},
  wordpress_object_cache:{name:'wordpress_object-cache_show-memcached-status',scope:'installation',shape:readStatus},
  hosting_website_settings:{name:'hosting_websites_get-settings',scope:'site_domain',schema:schema(['domain'],{domain:'string'}),shape:websiteSettings},
  hosting_website_domains:{name:'hosting_websites_list-domains',scope:'site_domain',schema:schema(['domain'],{domain:'string'}),shape:websiteDomains},
  hosting_cron_summary:{name:'hosting_cron-jobs_list',scope:'account',summary:true,schema:schema(['username'],{username:'string'}),shape:cronSummary},
  hosting_website_setup_status:{name:'hosting_websites_list-setups',scope:'site_order',schema:schema([],{order_id:'integer',domain:'string'}),shape:setupStatus},
  hosting_php_configuration:{name:'hosting_php_get',scope:'site',shape:php},
  hosting_redirects_summary:{name:'hosting_redirects_list-website',scope:'site',summary:true,params:{page:1,per_page:100},shape:v=>{need(obj(v)&&obj(v.meta)&&v.meta.current_page===1,'INVALID_SITE_READ_RESPONSE');const returned=count(v.data,100),total=numeric(v.meta.total);need(returned<=total,'INVALID_SITE_READ_RESPONSE');return {total,returned,details_omitted:true}}},
  hosting_git_summary:{name:'hosting_git_list-website-repositories',scope:'site',summary:true,shape:v=>({total:count(v),details_omitted:true})},
  hosting_databases_inventory:{name:'hosting_databases_list',scope:'site',schema:pagination,page:true,shape:databaseShape},
  hosting_plan_summary:{name:'hosting_orders_list',scope:'order',summary:true,schema:schema([],{order_ids:'array',page:'integer',per_page:'integer'}),shape:planShape},
  hosting_datacenters:{name:'hosting_datacenters_list',scope:'order',schema:schema(['order_id'],{order_id:'integer'}),shape:datacenters},
  dns_snapshots_inventory:{name:'dns_snapshots_list',scope:'domain',schema:schema(['domain'],{domain:'string'}),shape:snapshotList},
  dns_snapshot_records:{name:'dns_snapshots_get',scope:'dns_snapshot',schema:schema(['domain','snapshotId'],{domain:'string',snapshotId:'integer'}),dependsOn:'dns_snapshots_list',shape:snapshotDetail},
  dns_records:{name:'dns_records_list',scope:'domain',schema:schema(['domain'],{domain:'string'}),shape:dnsShape},
  domains_registration:{name:'domains_portfolio_get',scope:'domain',schema:schema(['domain'],{domain:'string'}),shape:domainShape},
  domains_renewal:{name:'domains_portfolio_renewal-information',scope:'domain',schema:schema(['domain'],{domain:'string'}),shape:domainShape},
  hosting_files_inventory:{name:'hosting_files_list-website-and-directories',scope:'file_root',schema:schema(['domain','username'],{domain:'string',username:'string',directory:'string',max_depth:'integer',max_items:'integer',offset:'integer'}),shape:fileListShape}
});
export function reviewedSitePolicies(operations){
  return Object.entries(SITE_READS).filter(([,policy])=>{
    const op=operations.find(x=>x.name===policy.name);
    if(!op||op.hidden||op.internal||op.annotations?.readOnlyHint!==true||op.annotations?.destructiveHint!==false)return false;
    const keys=policy.scope==='installation'?['software','username']:['domain','username'];
    const expected=policy.schema??{required:keys,properties:{...Object.fromEntries(keys.map(k=>[k,'string'])),...Object.fromEntries(Object.keys(policy.params??{}).map(k=>[k,'integer']))}};
    const actual=op.inputSchema;
    return actual?.type==='object'&&Array.isArray(actual.required)&&JSON.stringify([...actual.required].sort())===JSON.stringify([...expected.required].sort())&&Object.entries(expected.properties).every(([k,type])=>actual.properties?.[k]?.type===type);
  });
}
export async function invokeReviewedSiteRead({action,site,args={},enabled,resolveSite,resolveInstallation,resolveFileTarget,run}){
  need(typeof action==='string'&&Object.hasOwn(SITE_READS,action),'UNKNOWN_OR_DISABLED_OPERATION');
  const policy=SITE_READS[action];
  need(enabled.includes(policy.name),'SITE_READ_POLICY_NOT_AVAILABLE');
  const allowedArgs=policy.scope==='file_root'?['directory','offset']:policy.page?['page']:policy.scope==='site_dns'?['record_type']:policy.scope==='plugin_search'?['query']:policy.scope==='dns_snapshot'?['snapshot_id']:[];
  need(obj(args)&&Object.keys(args).every(k=>allowedArgs.includes(k)),'INVALID_SITE_READ_ARGUMENTS');
  const recordType=args.record_type??'A',query=args.query;
  if(policy.scope==='site_dns')need(['A','AAAA'].includes(recordType),'INVALID_PROPAGATION_RECORD_TYPE');
  if(policy.scope==='plugin_search')need(typeof query==='string'&&query===query.trim()&&/^[A-Za-z0-9][A-Za-z0-9 _-]{2,79}$/.test(query),'INVALID_PLUGIN_SEARCH');
  const requestedSnapshot=policy.scope==='dns_snapshot'?snapshotId(args.snapshot_id):null;
  const page=args.page??1;
  need(Number.isSafeInteger(page)&&page>=1&&page<=100,'INVALID_SITE_READ_PAGE');
  const directory=policy.scope==='file_root'?safeRelative(args.directory??'',true):'';
  const offset=args.offset??0;
  need(Number.isSafeInteger(offset)&&offset>=0&&offset<=100000,'INVALID_SITE_READ_OFFSET');
  const target=await resolveSite(site);
  let identity,installation,snapshot,full=directory,excludedRoots=[];
  if(policy.scope==='installation')identity=await resolveInstallation(target);
  else if(policy.scope==='installation_validity'){
    installation=await resolveInstallation(target,{requireValid:false});
    identity={username:installation.username,software_ids:[installation.software],force:false};
  }else if(policy.scope==='site_dns'){
    identity={domain:target.site,type:recordType};
  }else if(policy.scope==='plugin_search'){
    identity={search:query};
  }else if(policy.scope==='order'){
    need(Number.isSafeInteger(target.order)&&target.order>0,'ORDER_SCOPE_MISMATCH');
    identity=action==='hosting_plan_summary'?{order_ids:[target.order],page:1,per_page:100}:{order_id:target.order};
  }else if(policy.scope==='account'){
    need(typeof target.username==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(target.username),'ACCOUNT_SCOPE_MISMATCH');
    identity={username:target.username};
  }else if(policy.scope==='site_order'){
    need(Number.isSafeInteger(target.order)&&target.order>0,'ORDER_SCOPE_MISMATCH');
    identity={order_id:target.order,domain:target.site};
  }else if(policy.scope==='site_domain'){
    identity={domain:target.site};
  }else if(policy.scope==='dns_snapshot'){
    need(target.parent===null||target.parent===undefined,'EXACT_PRIMARY_DOMAIN_REQUIRED');
    need(enabled.includes(policy.dependsOn),'SITE_READ_POLICY_NOT_AVAILABLE');
    const inventory=snapshotList(await run(policy.dependsOn,{domain:target.site}));
    snapshot=inventory.snapshots.find(row=>row.id===requestedSnapshot);
    need(snapshot,'DNS_SNAPSHOT_NOT_FOUND_FOR_SITE');
    identity={domain:target.site,snapshotId:snapshot.id};
  }else if(policy.scope==='domain'){
    need(target.parent===null||target.parent===undefined,'EXACT_PRIMARY_DOMAIN_REQUIRED');
    identity={domain:target.site};
  }else if(policy.scope==='file_root'){
    need(typeof resolveFileTarget==='function','FILE_ROOT_RESOLVER_REQUIRED');
    const fileTarget=await resolveFileTarget(target);
    excludedRoots=fileTarget.excludedRoots??[];
    need(Array.isArray(excludedRoots)&&excludedRoots.every(root=>safeRelative(root)===root),'INCOMPLETE_FILE_ROOT_INVENTORY');
    need(!isExcluded(directory,excludedRoots),'NESTED_WEBSITE_ROOT_EXCLUDED');
    full=[fileTarget.prefix,directory].filter(Boolean).join('/');
    identity={username:fileTarget.username,domain:fileTarget.domain,directory:full,max_depth:1,max_items:100,offset};
  }else identity={username:target.username,domain:target.site,...(policy.page?{page,per_page:100,is_assigned:true}:{})};
  const data=await run(policy.name,{...identity,...policy.params});
  return {site:target.site,operation:policy.name,coverage:policy.summary?'summary_only':'projected_read',data:policy.shape(data,{target,page,directory,full,offset,excludedRoots,installation,recordType,query,snapshot}),source:'official_hostinger_mcp',write_access_verified:false};
}
