import path from 'node:path';
import {identifyCache,exactWordPressInstall} from './cache-plan.mjs';
import {need,domain,relative,GateError,jsonRequest} from './security.mjs';
const API='https://developers.hostinger.com/api/hosting/v1';
const MAX_PAGES=50;
export function providerRoot(v){
  need(typeof v==='string'&&v.startsWith('/')&&path.posix.normalize(v)===v&&!v.includes('\\')&&!v.includes('//')&&v.split('/').slice(1).every(s=>/^[A-Za-z0-9_.-]{1,255}$/.test(s)&&s!=='.'&&s!=='..')&&v.split('/').includes('public_html'),'UNVERIFIED_PROVIDER_ROOT');
  return v;
}
const segment=v=>encodeURIComponent(v);
export class HostingerProvider {
  constructor({token,orders,request=jsonRequest,rateLimit={until:0},now=()=>Date.now()}){
    need(typeof token==='string'&&token.length>=16&&token.length<=8192&&!/[\r\n]/.test(token),'MISSING_HOSTINGER_TOKEN');
    need(Array.isArray(orders)&&orders.length>0&&orders.length<=100&&orders.every(x=>Number.isSafeInteger(x)&&x>0),'INVALID_ORDER_SCOPE');
    this.token=token;this.orders=[...new Set(orders)];this.request=request;this.rateLimit=rateLimit;this.now=now;
  }
  async call(route,query={},method='GET',statuses=method==='GET'?[200]:[200,204]){
    const url=new URL(API+route);for(const [k,v] of Object.entries(query))url.searchParams.set(k,String(v));
    if(this.rateLimit.until>this.now()){
      const blocked=new GateError('UPSTREAM_HTTP_429');blocked.retryAfterMs=this.rateLimit.until-this.now();throw blocked;
    }
    try{return await this.request(url.href,{hosts:['developers.hostinger.com'],method,headers:{Authorization:'Bearer '+this.token,Accept:'application/json'},limit:4*1024*1024,statuses});}
    catch(e){if(e instanceof GateError&&e.code==='UPSTREAM_HTTP_429'){
      const delay=Number.isSafeInteger(e.retryAfterMs)&&e.retryAfterMs>0?e.retryAfterMs:60000;
      this.rateLimit.until=Math.max(this.rateLimit.until,this.now()+delay);e.retryAfterMs=delay;
    }throw e;}
  }
  async websites({includeInventoryOnly=false}={}){
    const result=[];
    for(const order of this.orders){
      let total=null,seen=0,complete=false;
      for(let page=1;page<=MAX_PAGES;page++){
        const response=await this.call('/websites',{order_id:order,page,per_page:100});
        need(Array.isArray(response?.data)&&Number.isSafeInteger(response?.meta?.total)&&response.meta.total>=0&&response.meta.current_page===page,'INVALID_WEBSITE_INVENTORY');
        if(total===null)total=response.meta.total;need(total===response.meta.total,'INVENTORY_CHANGED');
        seen+=response.data.length;
        for(const w of response.data){
          need(w.order_id===order&&typeof w.is_enabled==='boolean'&&typeof w.domain==='string','INVENTORY_SCOPE_MISMATCH');
          if(!w.is_enabled||typeof w.username!=='string'||typeof w.root_directory!=='string'){
            if(includeInventoryOnly){domain(w.domain);result.push({domain:w.domain,order,type:w.website_type??'unknown',inventoryOnly:true,enabled:w.is_enabled});}
            continue;
          }
          domain(w.domain);need(/^[A-Za-z0-9_-]{1,128}$/.test(w.username),'INVALID_ACCOUNT');
          result.push({domain:w.domain,account:w.username,root:providerRoot(w.root_directory),order,type:w.website_type??'unknown'});
        }
        need(seen<=total,'INVALID_WEBSITE_INVENTORY');if(seen===total){complete=true;break;}need(response.data.length>0,'INCOMPLETE_WEBSITE_INVENTORY');
      }
      need(complete,'INCOMPLETE_WEBSITE_INVENTORY');
    }
    need(new Set(result.map(x=>x.domain)).size===result.length,'AMBIGUOUS_SITE_INVENTORY');return result;
  }
  async subdomains(w){
    const r=await this.call('/accounts/'+segment(w.account)+'/websites/'+segment(w.domain)+'/subdomains');
    const rows=Array.isArray(r)?r:r?.data;need(Array.isArray(rows)&&rows.length<=1000,'INVALID_SUBDOMAIN_INVENTORY');
    const out=[];for(const x of rows){
      domain(x.domain);need(x.domain.endsWith('.'+w.domain),'SUBDOMAIN_SCOPE_MISMATCH');
      const root=providerRoot(x.root_directory);need(root.startsWith(w.root+'/')&&root!==w.root,'SUBDOMAIN_ROOT_NOT_ISOLATED');
      out.push({domain:x.domain,account:w.account,order:w.order,parent:w.domain,root,parentRoot:w.root,type:w.type,relativeRoot:root.slice(w.root.length+1)});
    }
    need(new Set(out.map(x=>x.domain)).size===out.length,'AMBIGUOUS_SUBDOMAIN');return out;
  }
  async resolve(site){
    domain(site);const all=await this.websites();const hits=[];
    for(const w of all){if(w.domain===site)hits.push({...w,parent:w.domain,parentRoot:w.root,relativeRoot:''});else if(site.endsWith('.'+w.domain))hits.push(...(await this.subdomains(w)).filter(s=>s.domain===site));}
    need(hits.length===1,'SITE_NOT_FOUND_OR_AMBIGUOUS');return hits[0];
  }
  async listFiles(site,dir,offset=0){
    relative(dir,true);need(Number.isInteger(offset)&&offset>=0&&offset<=100000,'INVALID_OFFSET');
    const full=[site.relativeRoot,dir].filter(Boolean).join('/');
    const r=await this.call('/accounts/'+segment(site.account)+'/domains/'+segment(site.parent)+'/files',{directory:full,max_depth:1,max_items:100,offset});
    need(r&&r.path===full&&Array.isArray(r.items)&&r.items.length<=100&&Number.isInteger(r.total_items)&&r.offset===offset,'INVALID_FILE_LIST');
    return {directory:dir,offset,total:r.total_items,items:r.items.map(x=>({name:x.name,path:x.path,type:x.type,size_bytes:x.size_bytes??null})),note:'Provider listing; confirm exact target before writes.'};
  }
  async preview(site,rel){
    const full=[site.relativeRoot,rel].filter(Boolean).join('/');
    const r=await this.call('/accounts/'+segment(site.account)+'/domains/'+segment(site.parent)+'/files/content',{path:full,from_line:0,max_lines:200});
    need(r&&r.path===full&&r.from_line===0&&typeof r.content==='string'&&Buffer.byteLength(r.content)<=64*1024&&Number.isInteger(r.total_lines)&&Number.isInteger(r.size_bytes),'NO_VERIFIED_TEXT_PREVIEW');
    return {path:rel,content:r.content,total_lines:r.total_lines,size_bytes:r.size_bytes,preview_only:true,note:'Line-based provider response; not a verified binary backup.'};
  }
  async checkInactiveExtension(site,kind){
    need(site.domain==='test.concept-webactueel-4.com'&&site.parent==='concept-webactueel-4.com'&&site.relativeRoot==='test'&&site.type==='wordpress','CANARY_STAGING_ONLY');
    need(['theme_css','plugin_readme'].includes(kind),'EXTENSION_COMMENT_PATH_NOT_ALLOWED');
    const software=exactWordPressInstall(await this.call('/wordpress/installations',{username:site.account,domain:site.domain,ownership:'all'}),site.domain,site.account);
    const theme=kind==='theme_css', expected=theme?'twentytwentyfive':'plugin-check';
    const raw=await this.call('/accounts/'+segment(site.account)+'/wordpress/'+segment(software)+(theme?'/themes':'/plugins'));
    const rows=Array.isArray(raw)?raw:raw?.data;
    need(Array.isArray(rows)&&rows.length<=500,'EXTENSION_STATUS_NOT_VERIFIED');
    const matches=rows.filter(x=>x?.name===expected);
    need(matches.length===1&&matches[0].status==='inactive','EXTENSION_STATUS_NOT_VERIFIED');
  }
  async inspectCache(site){
    domain(site.domain);
    need(/^[A-Za-z0-9_-]{1,128}$/.test(site.account??''),'INVALID_ACCOUNT');
    const failClosed=async f=>{try{return await f();}catch(e){if(e instanceof GateError&&['UPSTREAM_HTTP_404','UPSTREAM_HTTP_422','UPSTREAM_HTTP_403'].includes(e.code))return null;throw e;}};
    const base='/accounts/'+segment(site.account)+'/websites/'+segment(site.domain);
    const [server,cdn]=await Promise.all([failClosed(()=>this.call(base+'/cache/status')),failClosed(()=>this.call(base+'/cdn/status'))]);
    const wordpress=site.type==='wordpress'||site.type==='unknown';
    let plugins=null,cacheCategory=null,themes=null;
    if(wordpress){
      const raw=await failClosed(()=>this.call('/wordpress/installations',{username:site.account,domain:site.domain,ownership:'all'}));
      let software;
      try{software=exactWordPressInstall(raw,site.domain,site.account);}catch(e){if(e.code!=='WORDPRESS_INSTALLATION_NOT_VERIFIED'&&e.code!=='INVALID_WORDPRESS_INVENTORY')throw e;}
      if(software){
        const wp='/accounts/'+segment(site.account)+'/wordpress/'+segment(software);
        [plugins,cacheCategory,themes]=await Promise.all([failClosed(()=>this.call(wp+'/plugins')),failClosed(()=>this.call(wp+'/plugins',{category:'cache'})),failClosed(()=>this.call(wp+'/themes'))]);
      }
    }
    return identifyCache({server,cdn,plugins,cacheCategory,themes,wordpress});
  }
  async purgeCdn(site){
    need(site.domain===site.parent&&site.relativeRoot===''&&this.orders.includes(site.order),'EXACT_PRINCIPAL_CDN_SITE_REQUIRED');
    const receipt=await this.call('/accounts/'+segment(site.account)+'/websites/'+segment(site.domain)+'/cdn/purge',{},'DELETE',[200,202,204]);
    need(receipt===null||(receipt?.error===undefined&&receipt?.success!==false&&(receipt?.success===true||receipt?.message==='Request accepted')),'CDN_PURGE_NOT_ACKNOWLEDGED');
    return {status:'PROVIDER_CDN_PURGE_ACKNOWLEDGED',site:site.domain,scope:'cdn',note:'Hostinger CDN only. Plugin caches were not changed; frontend verification is separate.'};
  }
  async purgeConcept4StagingCdn(site){
    const target='test.concept-webactueel-4.com',parent='concept-webactueel-4.com';
    need(site.domain===target&&site.parent===parent&&site.relativeRoot==='test'&&site.root===site.parentRoot+'/test'&&
      site.parentRoot==='/home/'+site.account+'/domains/'+parent+'/public_html'&&this.orders.length===1&&this.orders[0]===site.order,'EXACT_STAGING_CDN_SITE_REQUIRED');
    const listed=await this.call('/websites',{domain:target,order_id:site.order,page:1,per_page:100});
    need(listed?.meta?.current_page===1&&listed.meta.total===1&&Array.isArray(listed.data)&&listed.data.length===1,'STAGING_CDN_DIRECT_MAPPING_REQUIRED');
    const w=listed.data[0];
    need(w.domain===target&&w.parent_domain===parent&&w.root_directory===site.root&&w.username===site.account&&w.order_id===site.order&&w.is_enabled===true,'STAGING_CDN_DIRECT_MAPPING_REQUIRED');
    const route='/accounts/'+segment(site.account)+'/websites/'+segment(target)+'/cdn';
    const status=await this.call(route+'/status');
    need(status?.is_enabled===true,'STAGING_CDN_NOT_VERIFIED_ENABLED');
    const receipt=await this.call(route+'/purge',{},'DELETE',[200,202,204]);
    need(receipt===null||(receipt?.error===undefined&&receipt?.success!==false&&(receipt?.success===true||receipt?.message==='Request accepted')),'CDN_PURGE_NOT_ACKNOWLEDGED');
    return {status:'PROVIDER_CDN_PURGE_ACKNOWLEDGED',site:target,scope:'staging_cdn_only',note:'Exact staging CDN endpoint only. Frontend cache verification is separate.'};
  }
  async purgeConcept8StagingServerCache(site){
    const target='test.concept-webactueel-8.com',parent='concept-webactueel-8.com';
    need(site.domain===target&&site.parent===parent&&site.relativeRoot==='test'&&site.root===site.parentRoot+'/test'&&
      site.parentRoot==='/home/'+site.account+'/domains/'+parent+'/public_html'&&this.orders.length===1&&this.orders[0]===site.order,'EXACT_STAGING_SERVER_CACHE_SITE_REQUIRED');
    const listed=await this.call('/websites',{domain:target,order_id:site.order,page:1,per_page:100});
    need(listed?.meta?.current_page===1&&listed.meta.total===1&&Array.isArray(listed.data)&&listed.data.length===1,'STAGING_SERVER_CACHE_DIRECT_MAPPING_REQUIRED');
    const w=listed.data[0];
    need(w.domain===target&&w.parent_domain===parent&&w.root_directory===site.root&&w.username===site.account&&w.order_id===site.order&&w.is_enabled===true,'STAGING_SERVER_CACHE_DIRECT_MAPPING_REQUIRED');
    const route='/accounts/'+segment(site.account)+'/websites/'+segment(target);
    const server=await this.call(route+'/cache/status'),cdn=await this.call(route+'/cdn/status');
    need(server?.is_enabled===true&&server.is_cacheless_mode_enabled===false,'STAGING_SERVER_CACHE_NOT_VERIFIED_ENABLED');
    need(cdn?.is_enabled===false,'STAGING_CDN_MUST_BE_VERIFIED_INACTIVE');
    const receipt=await this.call(route+'/cache/clear',{},'DELETE',[200,202,204]);
    need(receipt===null||(receipt?.error===undefined&&receipt?.success!==false&&(receipt?.success===true||receipt?.message==='Request accepted')),'CACHE_CLEAR_NOT_ACKNOWLEDGED');
    return {status:'PROVIDER_SERVER_CACHE_PURGE_ACKNOWLEDGED',site:target,scope:'staging_server_cache_only_when_cdn_inactive',frontend_verified:false};
  }
  async clearCache(site){
    need(site.relativeRoot&&site.parent!==site.domain,'STAGING_CACHE_SCOPE_REQUIRED');
    const receipt=await this.call('/accounts/'+segment(site.account)+'/websites/'+segment(site.parent)+'/cache/clear',{directory:site.relativeRoot,scope:'all'},'DELETE');
    need(receipt===null||typeof receipt==='object'&&receipt.success!==false&&receipt.error===undefined,'CACHE_CLEAR_NOT_ACKNOWLEDGED');
    return {status:'PROVIDER_CACHE_CLEAR_ACKNOWLEDGED',site:site.domain,directory:site.relativeRoot,note:'WordPress plugin cache and frontend acceptance must be checked separately.'};
  }
}

/**
 * Owner-authorized active Web/Cloud inventory. The same existing Hostinger
 * credential determines the accessible accounts. This provider cannot issue
 * provider writes; ScopedStorage keeps its separate explicit order allowlist.
 * Traverse actual API pagination; never silently stop at an arbitrary total.
 */
export class ActiveReadProvider extends HostingerProvider {
  async purgeConcept8StagingServerCache(){throw new GateError('READ_ONLY_PROVIDER');}
  async purgeConcept4StagingCdn(){throw new GateError('READ_ONLY_PROVIDER');}
  // Hostinger may expose one subdomain both as a website and as a child
  // of its parent. Coalesce only corroborated identical filesystem targets.
  // The configured provider used by ScopedStorage is deliberately unchanged.
  async resolve(site){
    domain(site);
    const all=await this.websites({includeInventoryOnly:true});
    const exact=all.find(w=>w.domain===site);
    need(!exact?.inventoryOnly,'SITE_NOT_FOUND_OR_AMBIGUOUS');
    const children=[];
    for(const w of all){
      if(!w.inventoryOnly&&site.endsWith('.'+w.domain)){
        children.push(...(await this.subdomains(w)).filter(x=>x.domain===site));
      }
    }
    need(children.length<=1,'SITE_NOT_FOUND_OR_AMBIGUOUS');
    if(exact&&children.length===1){
      const child=children[0];
      need(child.domain===exact.domain&&child.account===exact.account&&child.order===exact.order&&child.root===exact.root,'SITE_NOT_FOUND_OR_AMBIGUOUS');
      return {...child,type:exact.type};
    }
    if(exact)return {...exact,parent:exact.domain,parentRoot:exact.root,relativeRoot:''};
    need(children.length===1,'SITE_NOT_FOUND_OR_AMBIGUOUS');
    return children[0];
  }
  async call(route,query={},method='GET'){
    need(method==='GET','READ_ONLY_PROVIDER');
    return super.call(route,query,method);
  }
  async readAll(route,deadline){
    const result=[];let total=null,seen=0;
    for(let page=1;;page++){
      need(Date.now()<deadline,'INVENTORY_DEADLINE');
      const response=await this.call(route,{page,per_page:100});
      need(Array.isArray(response?.data)&&response.data.length<=100&&Number.isSafeInteger(response?.meta?.total)&&response.meta.total>=0&&response.meta.current_page===page,'INVALID_ACTIVE_INVENTORY');
      if(total===null)total=response.meta.total;
      need(total===response.meta.total,'INVENTORY_CHANGED');
      seen+=response.data.length;
      need(seen<=total,'INVALID_ACTIVE_INVENTORY');
      result.push(...response.data);
      if(seen===total)return result;
      need(response.data.length>0,'INCOMPLETE_ACTIVE_INVENTORY');
    }
  }
  async websites({includeInventoryOnly=false}={}){
    const deadline=Date.now()+25000;
    const orders=await this.readAll('/orders',deadline),known=new Set(),active=new Set();
    for(const o of orders){
      need(Number.isSafeInteger(o?.id)&&o.id>0&&typeof o.status==='string'&&!known.has(o.id),'INVALID_ACTIVE_ORDER_INVENTORY');
      known.add(o.id);if(o.status==='active')active.add(o.id);
    }
    if(active.size===0)return [];
    const rows=await this.readAll('/websites',deadline),result=[],domains=new Map();
    for(const w of rows){
      need(Number.isSafeInteger(w?.order_id)&&w.order_id>0&&known.has(w.order_id),'INVENTORY_SCOPE_MISMATCH');
      if(!active.has(w.order_id))continue;
      need(typeof w.is_enabled==='boolean'&&typeof w.domain==='string','INVENTORY_SCOPE_MISMATCH');
      domain(w.domain);
      const base={domain:w.domain,order:w.order_id,type:w.website_type??'unknown'};
      let entry;
      if(!w.is_enabled||typeof w.username!=='string'||typeof w.root_directory!=='string')entry={...base,inventoryOnly:true,enabled:w.is_enabled};
      else{
        need(/^[A-Za-z0-9_-]{1,128}$/.test(w.username),'INVALID_ACCOUNT');
        entry={...base,account:w.username,root:providerRoot(w.root_directory)};
      }
      const prior=domains.get(entry.domain);
      if(prior){
        need(!prior.inventoryOnly&&!entry.inventoryOnly&&['account','order','root','type'].every(k=>prior[k]===entry[k]),'AMBIGUOUS_SITE_INVENTORY');
        continue;
      }
      domains.set(entry.domain,entry);
      if(includeInventoryOnly||!entry.inventoryOnly)result.push(entry);
    }
    return result;
  }
}
