import {need,domain,relative} from './security.mjs';
import {providerRoot} from './provider.mjs';

const account=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
const within=(base,value)=>value===base||value.startsWith(base+'/');
const MAX_PAGES=100;

// Use the existing authenticated Hostinger provider transport. Resolve the
// complete approved order, rather than guessing a parent from its hostname.
export class ProductionInventoryProvider{
  constructor({provider,policies}){
    need(provider&&typeof provider.call==='function'&&policies instanceof Map&&policies.size>0,'INVALID_WORKER_PROVIDER');
    const orders=new Set([...policies.values()].map(p=>p.order)),accounts=new Set([...policies.values()].map(p=>p.account));
    need(orders.size===1&&accounts.size===1,'WORKER_REQUIRES_SINGLE_HOSTING_ACCOUNT');
    this.provider=provider;this.policies=policies;
  }
  async resolve(site){
    domain(site);const policy=this.policies.get(site);need(policy,'PRODUCTION_POLICY_REQUIRED');
    const records=new Map();let total=null,complete=false;
    for(let page=1;page<=MAX_PAGES;page++){
      const result=await this.provider.call('/websites',{order_id:policy.order,page,per_page:100});
      need(Array.isArray(result?.data)&&result.data.length<=100&&Number.isSafeInteger(result.meta?.total)&&result.meta.total>=0&&result.meta.current_page===page,'INCOMPLETE_WORKER_INVENTORY');
      if(total===null)total=result.meta.total;
      need(total===result.meta.total,'WORKER_INVENTORY_CHANGED');
      for(const row of result.data){
        need(row&&row.order_id===policy.order&&typeof row.is_enabled==='boolean','WORKER_INVENTORY_SCOPE_MISMATCH');
        domain(row.domain);need(!records.has(row.domain),'AMBIGUOUS_WORKER_INVENTORY');
        records.set(row.domain,row);
      }
      need(records.size<=total,'INCOMPLETE_WORKER_INVENTORY');
      if(records.size===total){complete=true;break}
      need(result.data.length>0,'INCOMPLETE_WORKER_INVENTORY');
    }
    need(complete,'INCOMPLETE_WORKER_INVENTORY');
    const target=records.get(site);
    need(target?.website_type==='wordpress'&&target.is_enabled===true&&target.username===policy.account&&providerRoot(target.root_directory)===policy.root,'PRODUCTION_TARGET_MAPPING_MISMATCH');
    const parentName=target.parent_domain||site;
    need(parentName===policy.parent,'PRODUCTION_TARGET_MAPPING_MISMATCH');
    const parent=records.get(parentName);
    need(parent?.is_enabled===true&&parent.username===policy.account&&!parent.parent_domain&&providerRoot(parent.root_directory)===policy.parentRoot,'PRODUCTION_TARGET_MAPPING_MISMATCH');
    const excluded=[];
    for(const row of records.values()){
      if(row.domain===site)continue;
      // Disabled mapped websites may still contain files. They remain isolated.
      if(row.website_type==='horizons'&&row.username===null&&row.root_directory===null&&row.parent_domain===null)continue;
      need(account(row.username),'INCOMPLETE_WORKER_ROOT_MAPPING');
      if(row.username!==policy.account)continue;
      const root=providerRoot(row.root_directory);
      need(root!==policy.root,'AMBIGUOUS_WORKER_ROOT');
      if(within(root,policy.root))need(row.domain===parentName&&parentName!==site&&root===policy.parentRoot,'UNEXPECTED_WORKER_ROOT_ANCESTOR');
      else if(within(policy.root,root))excluded.push(relative(root.slice(policy.root.length+1)));
    }
    return {domain:site,type:'wordpress',account:policy.account,order:policy.order,parent:parentName,root:policy.root,parentRoot:policy.parentRoot,relativeRoot:site===parentName?'':policy.root.slice(policy.parentRoot.length+1),excludedRoots:[...new Set(excluded)].sort()};
  }
}
