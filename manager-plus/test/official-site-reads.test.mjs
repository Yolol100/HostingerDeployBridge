import test from 'node:test';
import assert from 'node:assert/strict';
import {SITE_READS,reviewedSitePolicies,invokeReviewedSiteRead} from '../src/official-site-reads.mjs';
import {createOfficialReadBridge} from '../src/official-engine.mjs';
import {GateError} from '../src/security.mjs';
const rows=Object.values(SITE_READS).map(p=>({
 name:p.name,annotations:{readOnlyHint:true,destructiveHint:false},
 inputSchema:{type:'object',required:p.schema?.required??(p.scope==='site'?['username','domain']:['username','software']),properties:p.schema?Object.fromEntries(Object.entries(p.schema.properties).map(([k,type])=>[k,{type}])):{username:{type:'string'},[p.scope==='site'?'domain':'software']:{type:'string'},...(p.params?{page:{type:'integer'},per_page:{type:'integer'}}:{})}}
}));
const enabled=rows.map(x=>x.name),site='fixture.example.test';
const actor={scopes:new Set(['hosting:read'])};
const installation={username:'synthetic',software:'wp-1'};
const denied=(p,code)=>assert.rejects(p,e=>e instanceof GateError&&e.code===code);
function setup(action,response,overrides={}){
 const calls=[];
 const run=async(op,args)=>{calls.push({op,args});return response;};
 return {calls,invoke:()=>invokeReviewedSiteRead({action,site,enabled,resolveSite:async s=>({site:s,username:'synthetic'}),resolveInstallation:async()=>installation,run,...overrides})};
}
test('reviewed site policies require the exact upstream schema and read-only metadata',()=>{
 assert.equal(reviewedSitePolicies(rows).length,27);
 const changed=rows.map((x,i)=>i===0?{...x,inputSchema:{...x.inputSchema,required:['username','software','new_scope']}}:x);
 assert.equal(reviewedSitePolicies(changed).length,26);
 assert.equal(reviewedSitePolicies(rows.map(x=>({...x,hidden:true}))).length,0);
 assert.equal(reviewedSitePolicies(rows.map(x=>({...x,annotations:{readOnlyHint:true,destructiveHint:true}}))).length,0);
});
test('cache and maintenance reads use only resolved installation identity',async()=>{
 for(const [action,response,expected] of [
  ['wordpress_litespeed_cache',{is_installed:true,is_active:false,token:'private'},{is_installed:true,is_active:false}],
  ['wordpress_maintenance',{status:'disabled',secret:'private'},{status:'disabled'}],
  ['wordpress_object_cache',{status:'inactive'},{status:'inactive'}],
  ['wordpress_installations_list_core_updates',[{version:'7.1.0',type:'major',url:'https://private.invalid'}],{updates:[{version:'7.1.0',type:'major'}]}]
 ]){
  const f=setup(action,response);
  assert.deepEqual((await f.invoke()).data,expected);
  assert.deepEqual(f.calls,[{op:SITE_READS[action].name,args:installation}]);
 }
});
test('PHP data is projected to selected configuration and drops internal paths',async()=>{
 const f=setup('hosting_php_configuration',{php_version:'8.5',php_version_full:'8.5.1',php_versions:{supported:{'8.5':'PHP 8.5'}},options:{memory_limit:{value:'256M',type:'string',default:'128M',secret:'private'},include_path:{value:'/private'},'mail.force_extra_parameters':{value:'private'}},extensions:{curl:{state:'enabled',description:'private'}}});
 const result=await f.invoke();
 assert.equal(result.data.php_version,'8.5');assert.equal(result.data.options.memory_limit.value,'256M');
 assert.equal(result.data.extensions.curl,'enabled');
 assert.ok(!JSON.stringify(result).includes('/private')&&!JSON.stringify(result).includes('"secret"')&&!JSON.stringify(result).includes('force_extra_parameters'));
 assert.deepEqual(f.calls[0].args,{username:'synthetic',domain:site});
});
test('redirect and git responses are explicitly summary-only and suppress arbitrary URLs',async()=>{
 const r=setup('hosting_redirects_summary',{data:[{target:'https://private.invalid'}],meta:{current_page:1,total:3}});
 const v=await r.invoke();assert.equal(v.coverage,'summary_only');assert.deepEqual(v.data,{total:3,returned:1,details_omitted:true});
 assert.deepEqual(r.calls[0].args,{username:'synthetic',domain:site,page:1,per_page:100});
 const g=setup('hosting_git_summary',[{url:'https://private.invalid'}]);assert.deepEqual((await g.invoke()).data,{total:1,details_omitted:true});
});
test('malformed responses, arbitrary methods, disabled policies and failed resolution are blocked',async()=>{
 await denied(setup('wordpress_litespeed_cache',{is_installed:'yes',is_active:true}).invoke(),'INVALID_SITE_READ_RESPONSE');
 await denied(setup('hosting_redirects_summary',{data:[{}],meta:{current_page:2,total:1}}).invoke(),'INVALID_SITE_READ_RESPONSE');
 await denied(setup('hosting_php_configuration',{}).invoke(),'INVALID_PHP_CONFIGURATION');
 await denied(setup('__proto__',{}).invoke(),'UNKNOWN_OR_DISABLED_OPERATION');
 await denied(setup('hosting_git_summary',[],{enabled:[]}).invoke(),'SITE_READ_POLICY_NOT_AVAILABLE');
 const f=setup('hosting_git_summary',[],{resolveSite:async()=>{throw new GateError('SITE_NOT_FOUND_OR_AMBIGUOUS')}});
 await denied(f.invoke(),'SITE_NOT_FOUND_OR_AMBIGUOUS');assert.equal(f.calls.length,0);
});
test('bridge rejects supplied account/order and resolves exact site before dispatch',async()=>{
 const inventory={name:'hosting_websites_list',annotations:{readOnlyHint:true,destructiveHint:false}};
 const invokes=[];
 const bridge=createOfficialReadBridge({operations:[inventory,...rows],orders:[1],searchOperations:()=>[],invoke:async(_,input)=>{
  invokes.push(input);
  const data=input.operation==='hosting_websites_list'?{data:[{domain:site,website_type:'wordpress',order_id:1,username:'synthetic',is_enabled:true}],meta:{total:1,current_page:1}}:[{}];
  return {content:[{type:'text',text:JSON.stringify(data)}]};
 }});
 await denied(bridge('official_site_read',{site,action:'hosting_git_summary',username:'different'},actor),'INVALID_ARGUMENTS');
 await denied(bridge('official_site_read',{site,action:'wordpress_maintenance'},actor),'SITE_READ_POLICY_NOT_AVAILABLE');
 assert.equal(invokes.length,0);
 const result=await bridge('official_site_read',{site,action:'hosting_git_summary'},actor);
 assert.equal(result.data.total,1);
 assert.equal(invokes[1].params.username,'synthetic');assert.equal(invokes[1].params.domain,site);
});

test('PHP settings permit empty inherited values observed in real provider responses',async()=>{
 const f=setup('hosting_php_configuration',{php_version:'8.5',php_version_full:'8.5.1',php_versions:{supported:{'8.5':'8.5'}},options:{max_execution_time:{value:'',default:'30'},'session.cookie_samesite':{value:'',default:''}},extensions:{core:{state:'build-in'}}});
 const r=await f.invoke();assert.equal(r.data.options.max_execution_time.value,'');assert.equal(r.data.options['session.cookie_samesite'].default,'');
});
test('database inventory is site-bound and excludes connection details',async()=>{
 const f=setup('hosting_databases_inventory',{data:[{domain:site,name:'fixture_db',user:'secret-user',host:'private-host',disk_usage_mb:2.5,max_size_mb:512}],meta:{total:1,current_page:1}});
 const r=await f.invoke();assert.deepEqual(r.data.databases,[{name:'fixture_db',disk_usage_mb:2.5,max_size_mb:512}]);
 assert.deepEqual(f.calls[0].args,{username:'synthetic',domain:site,page:1,per_page:100,is_assigned:true});
 await denied(setup('hosting_databases_inventory',{data:[{domain:'other.example.test',name:'x',disk_usage_mb:1,max_size_mb:1}],meta:{total:1,current_page:1}}).invoke(),'DATABASE_SCOPE_MISMATCH');
});
test('order and datacenter operations use only resolved order identity',async()=>{
 const resolveSite=async()=>({site,username:'synthetic',order:123,parent:null});
 const f=setup('hosting_plan_summary',{data:[{id:123,plan:{name:'Cloud Professional'},status:'active',client_id:456}],meta:{current_page:1,total:1}},{resolveSite});
 const r=await f.invoke();assert.deepEqual(r.data,{plan:'Cloud Professional',status:'active'});assert.deepEqual(f.calls[0].args,{order_ids:[123],page:1,per_page:100});
 await denied(setup('hosting_plan_summary',{data:[{id:456}],meta:{current_page:1,total:1}},{resolveSite}).invoke(),'ORDER_SCOPE_MISMATCH');
 const g=setup('hosting_datacenters',[{title:'Fixture',code:'test',coordinates:{lat:1,lon:2}}],{resolveSite});
 assert.deepEqual((await g.invoke()).data,{datacenters:[{title:'Fixture',code:'test'}]});assert.deepEqual(g.calls[0].args,{order_id:123});
});
test('DNS and domain details stay on exact approved primary domain and redact verification data',async()=>{
 const f=setup('dns_records',[{name:'@',type:'A',ttl:3600,records:[{content:'192.0.2.1',is_disabled:false}]},{name:'@',type:'TXT',ttl:300,records:[{content:'private-token',is_disabled:false}]}]);
 const r=await f.invoke();assert.equal(r.data.records[0].records[0].content,'192.0.2.1');assert.equal(r.data.records[1].records[0].content,null);
 const g=setup('domains_registration',{domain:site,status:'active',is_locked:true,domain_contacts:{owner_id:123},contact_verification:{email:{status:'private'}}});
 assert.deepEqual((await g.invoke()).data,{domain:site,status:'active',is_locked:true});
 await denied(setup('domains_renewal',{domain:'other.example.test',status:'active'}).invoke(),'DOMAIN_SCOPE_MISMATCH');
 const h=setup('dns_records',[],{resolveSite:async()=>({site,username:'synthetic',parent:'example.test'})});
 await denied(h.invoke(),'EXACT_PRIMARY_DOMAIN_REQUIRED');assert.equal(h.calls.length,0);
});
test('file inventory translates provider-relative listing, filters protected and unsafe entries, and preserves pagination',async()=>{
 const f=setup('hosting_files_inventory',{path:'stage/wp-content',offset:0,total_items:4,items:[{name:'style.css',path:'style.css',type:'file',size_bytes:10},{name:'wp-config.php',path:'wp-config.php',type:'file',size_bytes:20},{name:'themes',path:'themes',type:'directory',size_bytes:0},{name:'outside',path:'outside',type:'symlink',size_bytes:0}]},{args:{directory:'wp-content'},resolveFileTarget:async()=>({username:'synthetic',domain:'example.test',prefix:'stage'})});
 const r=await f.invoke();assert.deepEqual(r.data.items.map(x=>x.path),['wp-content/style.css','wp-content/themes']);assert.equal(r.data.filtered,2);
 assert.deepEqual(f.calls[0].args,{username:'synthetic',domain:'example.test',directory:'stage/wp-content',max_depth:1,max_items:100,offset:0});
 await denied(setup('hosting_files_inventory',{}, {args:{directory:'../other'}}).invoke(),'INVALID_SITE_RELATIVE_PATH');
 const g=setup('hosting_files_inventory',{path:'stage',offset:0,total_items:1,items:[{name:'file.txt',path:'../other/file.txt',type:'file',size_bytes:1}]},{resolveFileTarget:async()=>({username:'synthetic',domain:'example.test',prefix:'stage'})});
 await denied(g.invoke(),'FILE_LIST_SCOPE_MISMATCH');
});
test('file inventory independently resolves exact parent mapping, rejects cross-account parent',async()=>{
 const inventory={name:'hosting_websites_list',annotations:{readOnlyHint:true,destructiveHint:false}};
 const primary='example.test',sub='stage.example.test',root='/home/synthetic/domains/example.test/public_html';
 const calls=[];
 let parentAccount='synthetic';
 const bridge=createOfficialReadBridge({operations:[inventory,...rows],orders:[1],searchOperations:()=>[],invoke:async(_,input)=>{
  calls.push(input);
  let data;
  if(input.operation==='hosting_websites_list'){
   const record=domain=>({domain,website_type:'wordpress',order_id:1,username:domain===sub?'synthetic':parentAccount,is_enabled:true,parent_domain:domain===sub?primary:null,root_directory:domain===sub?root+'/stage':root});
   const dataRows=input.params.domain?[record(input.params.domain)]:[record(primary),record(sub)];
   data={data:dataRows,meta:{total:dataRows.length,current_page:1}};
  }else data={path:'stage',offset:0,total_items:1,items:[{name:'index.php',path:'index.php',type:'file',size_bytes:8}]};
  return {content:[{type:'text',text:JSON.stringify(data)}]};
 }});
 const result=await bridge('official_site_read',{site:sub,action:'hosting_files_inventory'},actor);
 assert.equal(result.data.items[0].path,'index.php');assert.equal(calls[3].params.domain,primary);assert.equal(calls[3].params.directory,'stage');
 parentAccount='other';
 await denied(bridge('official_site_read',{site:sub,action:'hosting_files_inventory'},actor),'PARENT_SCOPE_MISMATCH');
});

test('file inventory excludes other registered site roots, including non-WordPress sites',async()=>{
 const inventory={name:'hosting_websites_list',annotations:{readOnlyHint:true,destructiveHint:false}};
 const primary='example.test',child='child.example.test',root='/home/synthetic/domains/example.test/public_html';
 const calls=[];
 let childRoot=root+'/child',childType='other',childEnabled=true;
 const record=(domain,type,root_directory,parent_domain)=>({domain,website_type:type,order_id:1,username:'synthetic',is_enabled:true,parent_domain,root_directory});
 const bridge=createOfficialReadBridge({operations:[inventory,...rows],orders:[1],searchOperations:()=>[],invoke:async(_,input)=>{
  calls.push(input);let data;
  if(input.operation==='hosting_websites_list'){
    const all=[record(primary,'wordpress',root,null),{...record(child,childType,childRoot,primary),is_enabled:childEnabled}];
    const dataRows=input.params.domain?all.filter(x=>x.domain===input.params.domain):all;
    data={data:dataRows,meta:{total:dataRows.length,current_page:1}};
  }else data={path:'',offset:0,total_items:2,items:[{name:'index.php',path:'index.php',type:'file',size_bytes:8},{name:'child',path:'child',type:'directory',size_bytes:0}]};
  return {content:[{type:'text',text:JSON.stringify(data)}]};
 }});
 const result=await bridge('official_site_read',{site:primary,action:'hosting_files_inventory'},actor);
 assert.deepEqual(result.data.items.map(x=>x.name),['index.php']);assert.equal(result.data.filtered,1);
 await denied(bridge('official_site_read',{site:primary,action:'hosting_files_inventory',directory:'child/wp-content'},actor),'NESTED_WEBSITE_ROOT_EXCLUDED');
 assert.equal(calls.filter(x=>x.operation==='hosting_files_list-website-and-directories').length,1);
 childEnabled=false;
 const disabled=await bridge('official_site_read',{site:primary,action:'hosting_files_inventory',directory:''},actor);
 assert.ok(!JSON.stringify(disabled).includes('"name":"child"'));
 childRoot=root;await denied(bridge('official_site_read',{site:primary,action:'hosting_files_inventory'},actor),'AMBIGUOUS_FILE_ROOT');
});

test('only the explicitly unmapped Horizons product is excluded from filesystem inventory',async()=>{
 const inventory={name:'hosting_websites_list',annotations:{readOnlyHint:true,destructiveHint:false}};
 const root='/home/synthetic/domains/example.test/public_html',primary='example.test';
 const siteRow={domain:primary,website_type:'wordpress',order_id:1,username:'synthetic',is_enabled:true,parent_domain:null,root_directory:root};
 let managed={domain:'managed.example.test',website_type:'horizons',order_id:1,username:null,is_enabled:true,parent_domain:null,root_directory:null};
 const calls=[];
 const bridge=createOfficialReadBridge({operations:[inventory,...rows],orders:[1],searchOperations:()=>[],invoke:async(_,input)=>{
  calls.push(input);let data;
  if(input.operation==='hosting_websites_list'){
    const dataRows=input.params.domain?[siteRow]:[siteRow,managed];
    data={data:dataRows,meta:{total:dataRows.length,current_page:1}};
  }else data={path:'',offset:0,total_items:0,items:[]};
  return {content:[{type:'text',text:JSON.stringify(data)}]};
 }});
 assert.equal((await bridge('official_site_read',{site:primary,action:'hosting_files_inventory'},actor)).data.total,0);
 managed={...managed,website_type:'other'};
 await denied(bridge('official_site_read',{site:primary,action:'hosting_files_inventory'},actor),'INCOMPLETE_FILE_ROOT_INVENTORY');
 managed={...managed,website_type:'horizons',root_directory:root+'/managed'};
 await denied(bridge('official_site_read',{site:primary,action:'hosting_files_inventory'},actor),'INCOMPLETE_FILE_ROOT_INVENTORY');
 assert.equal(calls.filter(x=>x.operation==='hosting_files_list-website-and-directories').length,1);
});

test('AI option read preserves unknown null values and rejects missing or malformed status',async()=>{
 const f=setup('wordpress_ai_options',{is_llmstxt_enabled:null,is_web2agent_enabled:false,secret:'private'});
 assert.deepEqual((await f.invoke()).data,{is_llmstxt_enabled:null,is_web2agent_enabled:false});
 assert.deepEqual(f.calls[0].args,installation);
 await denied(setup('wordpress_ai_options',{is_llmstxt_enabled:true}).invoke(),'INVALID_SITE_READ_RESPONSE');
 await denied(setup('wordpress_ai_options',{is_llmstxt_enabled:'true',is_web2agent_enabled:false}).invoke(),'INVALID_SITE_READ_RESPONSE');
});
test('recommended plugin and order-bound catalogs expose only reviewed package fields',async()=>{
 const item={slug:'fixture-plugin',title:'Fixture',is_plan_upgrade_needed:false,link:'https://private.invalid',description:'private'};
 const projected={slug:'fixture-plugin',title:'Fixture',is_plan_upgrade_needed:false};
 const f=setup('wordpress_recommended_plugins',[item]);
 assert.deepEqual((await f.invoke()).data,{plugins:[projected]});
 assert.deepEqual(f.calls[0].args,installation);
 const resolveSite=async()=>({site,username:'synthetic',order:123,parent:null});
 const g=setup('wordpress_suggested_plugins',[{website_type:'business',plugins:[item]}],{resolveSite});
 assert.deepEqual((await g.invoke()).data,{groups:[{website_type:'business',plugins:[projected]}]});
 assert.deepEqual(g.calls[0].args,{order_id:123});
 const h=setup('wordpress_available_themes',[item],{resolveSite});
 assert.deepEqual((await h.invoke()).data,{themes:[projected]});
 assert.deepEqual(h.calls[0].args,{order_id:123});
 await denied(setup('wordpress_available_themes',[item],{resolveSite,args:{order_id:456}}).invoke(),'INVALID_SITE_READ_ARGUMENTS');
 await denied(setup('wordpress_available_themes',[item],{resolveSite:async()=>({site,username:'synthetic'})}).invoke(),'ORDER_SCOPE_MISMATCH');
 await denied(setup('wordpress_recommended_plugins',[{...item,is_plan_upgrade_needed:'false'}]).invoke(),'INVALID_SITE_READ_RESPONSE');
});

test('website settings support partial provider results, exact subdomain binding, and no secret error disclosure',async()=>{
 const resolveSite=async()=>({site,username:'synthetic',parent:'example.test',order:123});
 const f=setup('hosting_website_settings',{domain:site,ssl:{status:'active',provider:'lets-encrypt',is_lifetime:true,is_https_redirect_enabled:true,expires_at:null,last_error:'private'},cdn:{is_enabled:true},cache:null,cacheNote:'private'},{resolveSite});
 const r=await f.invoke();
 assert.equal(r.data.ssl.status,'active');assert.equal(r.data.cdn.is_enabled,true);
 assert.deepEqual(r.data.cache,{available:false,reason:'NOT_REPORTED'});
 assert.ok(!JSON.stringify(r).includes('private'));assert.deepEqual(f.calls[0].args,{domain:site});
 const partial=setup('hosting_website_settings',{domain:site,ssl:{error:'private'},cdn:{is_enabled:false},cache:{is_enabled:true,is_cacheless_mode_enabled:false}},{resolveSite});
 assert.deepEqual((await partial.invoke()).data.ssl,{available:false,reason:'PROVIDER_SECTION_UNAVAILABLE'});
 await denied(setup('hosting_website_settings',{domain:'other.example.test'},{resolveSite}).invoke(),'DOMAIN_SCOPE_MISMATCH');
});
test('extra website domains omit filesystem paths and reject out-of-scope subdomains',async()=>{
 const v={domain:site,parked:[{domain:'alias.example.test',type:'domain'},{domain:'192.0.2.1',type:'ip'}],subdomains:[{domain:'child.'+site,root_directory:'/private',subdomain:'child'}]};
 const f=setup('hosting_website_domains',v);
 const r=await f.invoke();assert.deepEqual(r.data.subdomains,{available:true,items:[{domain:'child.'+site}]});
 assert.equal(r.data.parked.items.length,2);assert.ok(!JSON.stringify(r).includes('/private'));
 await denied(setup('hosting_website_domains',{...v,subdomains:[{domain:'other.example.test'}]}).invoke(),'DOMAIN_SCOPE_MISMATCH');
});
test('cron inventory is account summary only and setup polling does not infer readiness',async()=>{
 const resolveSite=async()=>({site,username:'synthetic',order:123});
 const f=setup('hosting_cron_summary',[{username:'synthetic',uid:'private-id',time:'* * * * *',command:'private command'}],{resolveSite});
 const r=await f.invoke();assert.deepEqual(r.data,{scope:'hosting_account',total:1,commands_omitted:true});assert.equal(r.coverage,'summary_only');
 assert.deepEqual(f.calls[0].args,{username:'synthetic'});
 await denied(setup('hosting_cron_summary',[{username:'other'}],{resolveSite}).invoke(),'ACCOUNT_SCOPE_MISMATCH');
 const g=setup('hosting_website_setup_status',[],{resolveSite});
 assert.deepEqual((await g.invoke()).data,{window_hours:24,readiness_proven:false,setups:[]});
 assert.deepEqual(g.calls[0].args,{order_id:123,domain:site});
 const h=setup('hosting_website_setup_status',[{domain:site,order_id:123,status:'running',error:{message:'private'}}],{resolveSite});
 assert.deepEqual((await h.invoke()).data.setups,[{status:'running'}]);
 await denied(setup('hosting_website_setup_status',[{domain:'other.example.test',status:'running'}],{resolveSite}).invoke(),'SETUP_SCOPE_MISMATCH');
});

test('validity diagnostic accepts only exact resolved installation, including broken state, without force refresh',async()=>{
 const resolveInstallation=async(target,opts)=>{assert.deepEqual(opts,{requireValid:false});return installation};
 const f=setup('wordpress_installation_validity',[{software_id:installation.software,is_valid:false,secret:'private'}],{resolveInstallation});
 const r=await f.invoke();assert.deepEqual(r.data,{is_valid:false,force_refresh:false});
 assert.deepEqual(f.calls[0].args,{username:installation.username,software_ids:[installation.software],force:false});
 await denied(setup('wordpress_installation_validity',[{software_id:'different',is_valid:true}],{resolveInstallation}).invoke(),'INSTALLATION_SCOPE_MISMATCH');
 await denied(setup('wordpress_installation_validity',[],{resolveInstallation}).invoke(),'INSTALLATION_SCOPE_MISMATCH');
});
test('DNS propagation distinguishes no records, partial propagation and site availability',async()=>{
 const v={authoritative:{zone:'example.test',nameservers:[{records:['192.0.2.1'],ttl:300}]},vantage_points:[{records:['192.0.2.1'],is_propagated:true},{records:[],is_propagated:false}]};
 const f=setup('dns_propagation',v,{args:{record_type:'A'}});
 const r=await f.invoke();assert.equal(r.data.all_reported_propagated,false);assert.equal(r.data.vantage_points_propagated,1);assert.equal(r.data.website_availability_verified,false);assert.deepEqual(f.calls[0].args,{domain:site,type:'A'});
 const empty={authoritative:{zone:'example.test',nameservers:[{records:[],ttl:0}]},vantage_points:[{records:[],is_propagated:true}]};
 assert.equal((await setup('dns_propagation',empty).invoke()).data.all_reported_propagated,false);
 await denied(setup('dns_propagation',v,{args:{record_type:'TXT'}}).invoke(),'INVALID_PROPAGATION_RECORD_TYPE');
 await denied(setup('dns_propagation',{...v,authoritative:{...v.authoritative,zone:'other.test'}}).invoke(),'DNS_SCOPE_MISMATCH');
 await denied(setup('dns_propagation',v,{args:{record_type:'AAAA'}}).invoke(),'INVALID_DNS_RESPONSE');
});
test('plugin directory search has bounded query, projected results and no installation claim',async()=>{
 const v=[{slug:'fixture-plugin',title:'Fixture',icons:{svg:'private'},description:'untrusted'}];
 const f=setup('wordpress_plugin_search',v,{args:{query:'fixture plugin'}});
 const r=await f.invoke();assert.deepEqual(r.data,{query:'fixture plugin',results:[{slug:'fixture-plugin',title:'Fixture'}],scope:'public_wordpress_directory',installation_status_verified:false});assert.deepEqual(f.calls[0].args,{search:'fixture plugin'});
 for(const q of ['ab','https://invalid.test','a'.repeat(81),' fixture'])await denied(setup('wordpress_plugin_search',v,{args:{query:q}}).invoke(),'INVALID_PLUGIN_SEARCH');
 await denied(setup('wordpress_plugin_search',[...v,...v],{args:{query:'fixture'}}).invoke(),'AMBIGUOUS_PLUGIN_DIRECTORY_RESPONSE');
});

test('DNS snapshots list historical IDs and times without exposing reason or arbitrary metadata',async()=>{
 const v=[{id:5,created_at:'2026-01-03T10:00:00Z',reason:'private-provider-detail'}];
 const f=setup('dns_snapshots_inventory',v);
 assert.deepEqual((await f.invoke()).data,{snapshots:[{id:5,created_at:'2026-01-03T10:00:00Z'}]});
 assert.deepEqual(f.calls[0].args,{domain:site});
 await denied(setup('dns_snapshots_inventory',[...v,...v]).invoke(),'AMBIGUOUS_DNS_SNAPSHOT');
 await denied(setup('dns_snapshots_inventory',[{id:0,created_at:v[0].created_at}]).invoke(),'INVALID_DNS_SNAPSHOT_ID');
 await denied(setup('dns_snapshots_inventory',[{id:5,created_at:'invalid date'}]).invoke(),'INVALID_DNS_SNAPSHOT_DATE');
});
test('historical DNS records require a current exact-site inventory match and redact protected values',async()=>{
 const created_at='2026-01-03T10:00:00Z',id=5,calls=[];
 let listed=[{id,created_at}],response={id,created_at,reason:'private reason',snapshot:[{name:'@',type:'A',ttl:3600,records:[{content:'192.0.2.1',is_disabled:false}]},{name:'@',type:'TXT',ttl:300,records:[{content:'private-token',is_disabled:false}]}]};
 const run=async(op,params)=>{calls.push({op,params});return op==='dns_snapshots_list'?listed:response};
 const invoke=(args={snapshot_id:id},overrides={})=>invokeReviewedSiteRead({action:'dns_snapshot_records',site,args,enabled,resolveSite:async()=>({site,username:'synthetic',parent:null}),run,...overrides});
 const result=await invoke();
 assert.deepEqual(calls,[{op:'dns_snapshots_list',params:{domain:site}},{op:'dns_snapshots_get',params:{domain:site,snapshotId:id}}]);
 assert.equal(result.data.records[0].records[0].content,'192.0.2.1');
 assert.equal(result.data.records[1].records[0].content,null);
 assert.ok(!JSON.stringify(result).includes('private'));
 calls.length=0;
 await denied(invoke({snapshot_id:12}),'DNS_SNAPSHOT_NOT_FOUND_FOR_SITE');assert.equal(calls.length,1);
 calls.length=0;
 await denied(invoke({snapshot_id:id,domain:'other.example.test'}),'INVALID_SITE_READ_ARGUMENTS');
 await denied(invoke({snapshot_id:'5'}),'INVALID_DNS_SNAPSHOT_ID');
 await denied(invoke({snapshot_id:id},{resolveSite:async()=>({site,parent:'example.test'})}),'EXACT_PRIMARY_DOMAIN_REQUIRED');
 await denied(invoke({snapshot_id:id},{enabled:enabled.filter(x=>x!=='dns_snapshots_list')}),'SITE_READ_POLICY_NOT_AVAILABLE');
 assert.equal(calls.length,0);
 response={...response,id:6};await denied(invoke(),'DNS_SNAPSHOT_SCOPE_MISMATCH');
 response={...response,id,created_at:'2026-01-04T10:00:00Z'};await denied(invoke(),'DNS_SNAPSHOT_SCOPE_MISMATCH');
});
