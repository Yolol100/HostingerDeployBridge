import {domain,need,GateError} from './security.mjs';

const CACHE=new Map(Object.entries({
 'wp-rocket':'WP Rocket','litespeed-cache':'LiteSpeed Cache','wp-fastest-cache':'WP Fastest Cache',
 'w3-total-cache':'W3 Total Cache','wp-super-cache':'WP Super Cache','wp-optimize':'WP-Optimize',
 'cache-enabler':'Cache Enabler','sg-cachepress':'Speed Optimizer','hummingbird-performance':'Hummingbird',
 'hyper-cache':'Hyper Cache','breeze':'Breeze','autoptimize':'Autoptimize','redis-cache':'Redis Object Cache',
 'wp-cloudflare-page-cache':'Super Page Cache','flying-press':'FlyingPress','nitropack':'NitroPack',
 'ultracache-pro':'UltraCache Pro'
}));
const BUILDERS=new Map(Object.entries({'elementor':'Elementor','bb-plugin':'Beaver Builder','beaver-builder-lite-version':'Beaver Builder','js_composer':'WPBakery','divi-builder':'Divi Builder','oxygen':'Oxygen','breakdance':'Breakdance','siteorigin-panels':'SiteOrigin'}));
const BUILDER_THEMES=new Map(Object.entries({divi:'Divi',extra:'Divi',bricks:'Bricks'}));
const ACTIVE=new Set(['active','active-network','must-use','dropin']);
const ALL_STATUS=new Set([...ACTIVE,'inactive']);
const slug=/^[a-z0-9][a-z0-9_-]{0,127}$/;
const rows=v=>Array.isArray(v)?v:v?.data;
export function exactWordPressInstall(raw,site,account){
 const a=rows(raw);
 need(Array.isArray(a)&&a.length<=1000,'INVALID_WORDPRESS_INVENTORY');
 const found=a.filter(x=>x?.domain===site&&x.username===account&&x.directory==='');
 need(found.length===1&&found[0].is_valid===true&&/^\d{1,32}$/.test(found[0].id??''),'WORDPRESS_INSTALLATION_NOT_VERIFIED');
 let u;try{u=new URL(found[0].url);}catch{throw new GateError('WORDPRESS_INSTALLATION_NOT_VERIFIED');}
 need(u.protocol==='https:'&&u.hostname===site&&u.pathname==='/'&&!u.search&&!u.hash&&!u.username&&!u.password&&!u.port,'WORDPRESS_INSTALLATION_NOT_VERIFIED');
 return found[0].id;
}
function entries(raw){
 const r=rows(raw);
 need(Array.isArray(r)&&r.length<=500,'INVALID_CACHE_PLUGIN_INVENTORY');
 const m=new Map();
 for(const x of r){
  need(typeof x?.name==='string'&&slug.test(x.name)&&ALL_STATUS.has(x.status)&&!m.has(x.name),'INVALID_CACHE_PLUGIN_INVENTORY');
  m.set(x.name,x);
 }
 return m;
}
function layer(raw){
 const r=raw?.data??raw;
 return r?.is_enabled===true?'active':r?.is_enabled===false?'inactive':'unknown';
}
export function identifyCache({plugins,cacheCategory,themes,server,cdn,wordpress=true}){
 const kits=[],engines=[];
 let pluginState=wordpress?'unknown':'not_applicable', builderThemes='unknown';
 try{
  if(wordpress){
   const all=entries(plugins),category=entries(cacheCategory);
   for(const item of category.values())
    need(all.get(item.name)?.status===item.status,'CACHE_PLUGIN_INVENTORY_CHANGED');
   for(const [id,it] of all){
    if(!ACTIVE.has(it.status))continue;
    if(CACHE.has(id)||category.has(id))engines.push({id,name:CACHE.get(id)??id,status:it.status});
    if(BUILDERS.has(id))kits.push({id,name:BUILDERS.get(id),kind:'plugin'});
   }
   pluginState=engines.length?'detected':'none_in_provider_inventory';
  }
 }catch{
  engines.length=0;kits.length=0;
 }
 try{
  if(wordpress&&themes!==null&&themes!==undefined){
   const entriesBySlug=entries(themes);
   for(const [id,it] of entriesBySlug)if(it.status==='active'&&BUILDER_THEMES.has(id))kits.push({id,name:BUILDER_THEMES.get(id),kind:'theme'});
   builderThemes='checked';
  }
 }catch{}
 return {cache_plugins:engines,page_builders:kits,plugin_inventory:pluginState,theme_inventory:builderThemes,server_cache:layer(server),cdn_cache:layer(cdn),cacheless_mode:(server?.data??server)?.is_cacheless_mode_enabled===true};
}
export function cacheSequence(site,state,{stage=false,exactHostingTarget=false,available=[],separateCdn=false}={}){
 domain(site);const allow=new Set(available),steps=[];
 const add=(id,eligible=true)=>steps.push({id,status:eligible&&stage&&allow.has(id)?'available_for_exact_approval':'blocked_not_verified'});
 for(const x of state.page_builders)add(x.id==='elementor'?'elementor_css':'builder_'+x.id);
 for(const x of state.cache_plugins){
  if(x.id==='wp-rocket'&&x.status==='active'&&allow.has('wp_rocket_home'))add('wp_rocket_home');
  else add('plugin_'+x.id);
 }
 if(state.plugin_inventory==='unknown')steps.push({id:'wordpress_inventory',status:'blocked_not_verified'});
 const {server_cache:server,cdn_cache:cdn}=state;
 if(server==='active'&&!state.cacheless_mode){
  // One Hostinger request covers both layers. Never queue a second CDN purge.
  add('hostinger_server_and_optional_cdn',exactHostingTarget&&cdn!=='unknown');
 }else{
  if(server==='unknown')steps.push({id:'hostinger_server_inventory',status:'blocked_not_verified'});
  if(!separateCdn&&cdn==='active')add('hostinger_cdn_only',exactHostingTarget);
  else if(!separateCdn&&cdn==='unknown')steps.push({id:'hostinger_cdn_inventory',status:'blocked_not_verified'});
 }
 if(separateCdn){
  if(cdn==='active')add('hostinger_cdn_only');
  else if(cdn==='unknown')steps.push({id:'hostinger_cdn_inventory',status:'blocked_not_verified'});
 }
 return {site,steps,executed:false,note:'Read-only plan. Unknown or unsupported layers are never cleared implicitly.'};
}
