import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {ScopedStorage} from './core.mjs';
import {need,obj,domain,relative,filePath,sha} from './security.mjs';
import {providerRoot} from './provider.mjs';

const within=(base,value)=>value===base||value.startsWith(base+'/');
const identity=(record,policy)=>sha(Buffer.from(JSON.stringify({record,policy})));

// Separate opt-in policy. A configuration flag is not evidence that the hosting
// runtime actually owns the filesystem or that non-cooperating writers are excluded.
export function productionPolicies(rows){
  need(Array.isArray(rows)&&rows.length<=1000,'INVALID_PRODUCTION_POLICY');
  const out=new Map();
  for(const row of rows){
    obj(row,['site','parent','root','parentRoot','account','order','prefixes','allowCreate','allowDelete','exclusiveFilesystemLease'],['allowMove','allowDirectories']);
    domain(row.site);domain(row.parent);providerRoot(row.root);providerRoot(row.parentRoot);
    need(!out.has(row.site)&&typeof row.account==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(row.account)&&Number.isSafeInteger(row.order)&&row.order>0,'INVALID_PRODUCTION_TARGET');
    need(row.site===row.parent?row.root===row.parentRoot:row.site.endsWith('.'+row.parent)&&row.root!==row.parentRoot&&within(row.parentRoot,row.root),'INVALID_PRODUCTION_MAPPING');
    need(Array.isArray(row.prefixes)&&row.prefixes.length>=1&&row.prefixes.length<=100&&typeof row.allowCreate==='boolean'&&typeof row.allowDelete==='boolean'&&(row.allowMove===undefined||typeof row.allowMove==='boolean')&&(row.allowDirectories===undefined||typeof row.allowDirectories==='boolean')&&row.exclusiveFilesystemLease===true,'INVALID_PRODUCTION_POLICY');
    row.prefixes.forEach(v=>relative(v));
    out.set(row.site,Object.freeze({...row,environment:'production',allowMove:row.allowMove===true,allowDirectories:row.allowDirectories===true,allowCache:false,prefixes:Object.freeze([...new Set(row.prefixes)].sort())}));
  }
  return out;
}

// The remote worker must independently verify the provider mapping, nested
// site isolation, private storage and an exclusive operational writer lease.
export class ProductionStorage extends ScopedStorage{
  constructor({liveEnabled=false,...options}){
    super({...options,enabled:options.enabled===true&&liveEnabled===true});
    this.liveEnabled=liveEnabled===true;
  }
  async privateState(){
    const state=this.stateDir;
    need(typeof state==='string'&&!state.split('/').some(x=>['hbuilds','nodejs','public_html','htdocs','www','public'].includes(x.toLowerCase())),'STATE_DIRECTORY_IN_MANAGED_OR_PUBLIC_ROOT');
    need([...this.policies.values()].every(p=>!within(p.parentRoot,state)&&!within(state,p.parentRoot)&&!within(p.root,state)&&!within(state,p.root)),'OVERLAPPING_STATE_AND_SITE');
    return super.privateState();
  }
  async scope(site,rel=null){
    need(this.liveEnabled&&this.enabled,'PRODUCTION_WRITES_NOT_ENABLED');
    const policy=this.policies.get(domain(site));
    need(policy?.environment==='production'&&policy.exclusiveFilesystemLease===true,'PRODUCTION_POLICY_REQUIRED');
    const record=await this.provider.resolve(site);
    need(record?.domain===site&&record.type==='wordpress'&&record.parent===policy.parent&&record.root===policy.root&&record.parentRoot===policy.parentRoot&&record.account===policy.account&&record.order===policy.order,'PRODUCTION_TARGET_MAPPING_MISMATCH');
    const expected=policy.root===policy.parentRoot?'':policy.root.slice(policy.parentRoot.length+1);
    need(record.relativeRoot===expected,'PRODUCTION_TARGET_MAPPING_MISMATCH');
    need(Array.isArray(record.excludedRoots)&&record.excludedRoots.length<=1000&&record.excludedRoots.every(v=>relative(v)===v),'PRODUCTION_ROOT_ISOLATION_UNVERIFIED');
    need(!policy.prefixes.some(prefix=>record.excludedRoots.some(root=>within(prefix,root)||within(root,prefix))),'PRODUCTION_PREFIX_OVERLAPS_OTHER_SITE');
    if(rel!==null){filePath(rel);need(policy.prefixes.some(prefix=>within(prefix,rel)),'FILE_OUTSIDE_APPROVED_PREFIX');}
    return {site:record,policy,identity:identity(record,policy)};
  }
  async preflight(site,rel){
    const scoped=await this.scope(site,rel);
    const state=await this.privateState(),{full,parent}=await this.locate(scoped,rel);
    need(state.dev===parent.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');
    await fs.access(path.dirname(full),FC.R_OK|FC.W_OK|FC.X_OK);
    await fs.access(this.stateDir,FC.R_OK|FC.W_OK|FC.X_OK);
    const existing=await this.snapshot(scoped,rel);
    return {site,path:rel,environment:'production',local_access_checks_passed:true,baseline_exists:existing.meta!==null,baseline_sha256:existing.meta?.sha256??null,write_access_verified:false,website_changed:false};
  }
}
