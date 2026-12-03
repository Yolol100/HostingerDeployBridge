import path from 'node:path';
import {need,domain,relative,GateError,jsonRequest} from './security.mjs';
const API='https://developers.hostinger.com/api';
const ALL='all-accessible';
const MAX_PAGES=50;
export function providerRoot(v){
  need(typeof v==='string'&&v.startsWith('/')&&path.posix.normalize(v)===v&&!v.includes('\\')&&!v.includes('//')&&v.split('/').slice(1).every(s=>/^[A-Za-z0-9_.-]{1,255}$/.test(s)&&s!=='.'&&s!=='..')&&v.split('/').includes('public_html'),'UNVERIFIED_PROVIDER_ROOT');
  return v;
}
const segment=v=>encodeURIComponent(v);
export class HostingerProvider {
  constructor({token,orders=[],inventoryScope='orders',request=jsonRequest}){
    need(typeof token==='string'&&token.length>=16&&token.length<=8192&&!/[\r\n]/.test(token),'MISSING_HOSTINGER_TOKEN');
    need(['orders',ALL].includes(inventoryScope),'INVALID_INVENTORY_SCOPE');
    need(Array.isArray(orders)&&orders.length<=100&&orders.every(x=>Number.isSafeInteger(x)&&x>0)&&(inventoryScope===ALL?orders.length===0:orders.length>0),'INVALID_ORDER_SCOPE');
    this.token=token;this.orders=[...new Set(orders)];this.inventoryScope=inventoryScope;this.request=request;
  }
  async call(route,query={},method='GET',family='hosting'){
    need(this.inventoryScope!==ALL||method==='GET','ACCOUNT_INVENTORY_READ_ONLY');
    need(family==='hosting'||(this.inventoryScope===ALL&&family==='agency-hosting'&&route==='/websites'&&method==='GET'),'UNAPPROVED_API_FAMILY');
    const url=new URL(API+'/'+family+'/v1'+route);for(const [k,v] of Object.entries(query))url.searchParams.set(k,String(v));
    return this.request(url.href,{hosts:['developers.hostinger.com'],method,headers:{Authorization:'Bearer '+this.token,Accept:'application/json'},limit:4*1024*1024,statuses:method==='GET'?[200]:[200,204]});
  }
  // Enumerate the provider credential's own accessible inventory, not a guessed
  // order set. Bound pagination and fail closed on a drifting/incomplete response.
  async inventoryRows(family){
    const rows=[];let total=null;
    for(let page=1;page<=MAX_PAGES;page++){
      const r=await this.call('/websites',{page,per_page:100},'GET',family);
      need(Array.isArray(r?.data)&&r.data.length<=100&&Number.isSafeInteger(r?.meta?.total)&&r.meta.total>=0&&r.meta.total<=MAX_PAGES*100&&r.meta.current_page===page,'INVALID_WEBSITE_INVENTORY');
      if(total===null)total=r.meta.total;
      need(total===r.meta.total,'INVENTORY_CHANGED');
      rows.push(...r.data);
      need(rows.length<=total,'INVALID_WEBSITE_INVENTORY');
      if(rows.length===total)return rows;
      need(r.data.length>0,'INCOMPLETE_WEBSITE_INVENTORY');
    }
    throw new GateError('INCOMPLETE_WEBSITE_INVENTORY');
  }
  async inventory(){
    if(this.inventoryScope!==ALL)return this.websites();
    const validOrder=n=>Number.isSafeInteger(n)&&n>0;
    const label=(v)=>typeof v==='string'&&/^[a-zA-Z0-9_-]{1,64}$/.test(v)?v:'unknown';
    const web=(await this.inventoryRows('hosting')).map(w=>{
      need(w&&validOrder(w.order_id)&&typeof w.is_enabled==='boolean','INVALID_WEBSITE_INVENTORY');
      const site=domain(w.domain);
      const parent=w.parent_domain==null||w.parent_domain===''?null:domain(w.parent_domain);
      let root=null,account=null;
      if(w.is_enabled&&typeof w.username==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(w.username)&&typeof w.root_directory==='string'){
        try{root=providerRoot(w.root_directory);account=w.username;}catch(e){if(!(e instanceof GateError))throw e;}
      }
      return {domain:site,order:w.order_id,type:label(w.website_type),source:'web-cloud',enabled:w.is_enabled,parentDomain:parent,root,account,fileCandidate:Boolean(root&&account)};
    });
    need(new Set(web.map(w=>w.domain)).size===web.length,'AMBIGUOUS_SITE_INVENTORY');
    // Agency products have a distinct UID-based API and no verified filesystem
    // mapping through the legacy username/domain endpoints. Show metadata only.
    const agency=(await this.inventoryRows('agency-hosting')).map(w=>{
      need(w&&validOrder(w.order_id)&&typeof w.id==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(w.id)&&typeof w.state==='string'&&w.details&&typeof w.details==='object'&&!Array.isArray(w.details),'INVALID_AGENCY_INVENTORY');
      const d=w.details,domains=[];
      if(d.vhost!=null&&d.vhost!=='')domains.push(domain(d.vhost));
      if(d.domains!=null){
        need(Array.isArray(d.domains)&&d.domains.length<=100,'INVALID_AGENCY_INVENTORY');
        for(const x of d.domains)domains.push(domain(x?.fqdn));
      }
      const names=[...new Set(domains)].sort();
      return {domain:names.length===1?names[0]:null,domains:names,websiteId:w.id,order:w.order_id,type:label(d.type??w.platform),source:'agency',state:label(w.state),fileCandidate:false};
    });
    need(new Set(agency.map(w=>w.websiteId)).size===agency.length,'AMBIGUOUS_SITE_INVENTORY');
    return [...web,...agency];
  }
  async websites(){
    if(this.inventoryScope===ALL)return this.inventory();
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
          if(!w.is_enabled||typeof w.username!=='string'||typeof w.root_directory!=='string')continue;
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
    domain(site);
    if(this.inventoryScope===ALL){
      const all=await this.inventory(),hits=all.filter(w=>w.domain===site||w.domains?.includes(site));
      need(hits.length===1,'SITE_NOT_FOUND_OR_AMBIGUOUS');
      const w=hits[0];
      need(w.source==='web-cloud'&&w.fileCandidate,'UNVERIFIED_PROVIDER_ROOT');
      // Explicitly listed subdomains are not parent installations. Require
      // provider confirmation of the exact account/order and isolated root.
      if(w.parentDomain){
        const parents=all.filter(p=>p.source==='web-cloud'&&p.domain===w.parentDomain&&p.fileCandidate&&!p.parentDomain);
        need(parents.length===1&&parents[0].order===w.order&&parents[0].account===w.account,'SUBDOMAIN_SCOPE_MISMATCH');
        const children=(await this.subdomains(parents[0])).filter(s=>s.domain===site&&s.root===w.root);
        need(children.length===1,'SUBDOMAIN_ROOT_NOT_ISOLATED');return children[0];
      }
      return {...w,parent:w.domain,parentRoot:w.root,relativeRoot:''};
    }
    const all=await this.websites();const hits=[];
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
  async clearCache(site){
    need(site.relativeRoot&&site.parent!==site.domain,'STAGING_CACHE_SCOPE_REQUIRED');
    const receipt=await this.call('/accounts/'+segment(site.account)+'/websites/'+segment(site.parent)+'/cache/clear',{directory:site.relativeRoot,scope:'all'},'DELETE');
    need(receipt===null||typeof receipt==='object'&&receipt.success!==false&&receipt.error===undefined,'CACHE_CLEAR_NOT_ACKNOWLEDGED');
    return {status:'PROVIDER_CACHE_CLEAR_ACKNOWLEDGED',site:site.domain,directory:site.relativeRoot,note:'WordPress plugin cache and frontend acceptance must be checked separately.'};
  }
}
