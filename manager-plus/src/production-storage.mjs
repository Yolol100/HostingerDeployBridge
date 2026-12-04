import fs from 'node:fs/promises';
import {constants as FC} from 'node:fs';
import path from 'node:path';
import {ScopedStorage} from './core.mjs';
import {need,obj,domain,relative,filePath,sha} from './security.mjs';
import {providerRoot} from './provider.mjs';
import {createHostingerTusTransport} from './native-file-upload.mjs';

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
  constructor({liveEnabled=false,nativeUpload,...options}){
    super({...options,enabled:options.enabled===true&&liveEnabled===true});
    this.liveEnabled=liveEnabled===true;
    if(nativeUpload!==undefined){
      need(nativeUpload&&typeof nativeUpload.verifyDurableState==='function','NATIVE_UPLOAD_DURABILITY_ADAPTER_REQUIRED');
      this.nativeUpload=Object.freeze({...nativeUpload,allowedHosts:Object.freeze([...(nativeUpload.allowedHosts??[])])});
      // Validate the transport configuration without requesting credentials or granting authorization.
      createHostingerTusTransport({...this.nativeUpload,authorizeTarget:async()=>null});
    }
  }
  filePlanTransport(operation,data){
    return this.nativeUpload&&['create','replace'].includes(operation)&&Buffer.isBuffer(data)&&data.length>0?'hostinger_tus_https':'local_atomic';
  }
  validateFilePlanTransport(plan){
    if(plan.transport==='hostinger_tus_https'){
      need(['create','replace'].includes(plan.operation)&&Number.isSafeInteger(plan.after?.size)&&plan.after.size>0,'INVALID_FILE_PLAN_TRANSPORT');
      return;
    }
    super.validateFilePlanTransport(plan);
  }
  // Called exclusively by the verified production dispatcher after consuming
  // the independent signed receipt under its still-held outer lease.
  async applyApprovedFilePlan(subject,args,assertHeld){
    need(typeof assertHeld==='function','NATIVE_UPLOAD_APPROVAL_CONTEXT_REQUIRED');
    return super.apply(subject,args,Object.freeze({subject,args:Object.freeze({...args}),assertHeld}));
  }
  async filePlanWriter(x,authorization){
    const {plan,sc,next,old}=x;
    if(plan.transport!=='hostinger_tus_https')return super.filePlanWriter(x,authorization);
    this.validateFilePlanTransport(plan);
    need(this.nativeUpload,'NATIVE_UPLOAD_NOT_CONFIGURED');
    need(authorization&&typeof authorization.assertHeld==='function'&&typeof authorization.subject==='string'&&sha(authorization.subject)===plan.subject&&authorization.args?.plan_id===plan.id&&authorization.args?.site===plan.site&&authorization.args?.path===plan.path&&!Object.hasOwn(authorization.args,'destination'),'NATIVE_UPLOAD_APPROVAL_CONTEXT_REQUIRED');
    const approved=authorization.args,hold=authorization.assertHeld;
    await hold();
    // Re-read the exact plan bytes and backup through the existing loader;
    // do not trust a caller-supplied pathname, baseline, or backup digest.
    const verified=await this.load(authorization.subject,approved);
    need(verified.sc.identity===sc.identity&&verified.plan.transport===plan.transport&&verified.next.equals(next)&&((old===null&&verified.old===null)||(old!==null&&verified.old?.equals(old))),'NATIVE_UPLOAD_PLAN_CHANGED');
    const state=await this.privateState();
    const claim=Object.freeze({plan_id:plan.id,approval_sha256:approved.approval_sha256,site:plan.site,path:plan.path,target_sha256:sc.identity,backup_sha256:plan.before?.sha256??null,payload_sha256:plan.after.sha256,state_device:String(state.dev)});
    const claimDigest=sha(Buffer.from(JSON.stringify(claim)));
    // This is a trusted deployment adapter, NOT an environment flag or an
    // assertion supplied by an MCP client. It must substantiate persisted
    // plan/backup state and shared replay storage for the exact request.
    const evidence=await this.nativeUpload.verifyDurableState(claim,claimDigest);
    need(evidence&&evidence.claim_sha256===claimDigest&&evidence.plan_persistence_verified===true&&evidence.replay_storage_verified===true&&(old===null||evidence.backup_sha256===claim.backup_sha256&&evidence.backup_persistence_verified===true),'NATIVE_UPLOAD_DURABILITY_NOT_VERIFIED');
    const input={site:plan.site,path:plan.path,username:sc.site.account,parent:sc.site.parent,provider_path:[sc.site.relativeRoot,plan.path].filter(Boolean).join('/'),data:next,sha256:plan.after.sha256,baseline_sha256:claim.backup_sha256,approval_sha256:approved.approval_sha256};
    return async()=>{
      let observed=null,borrowed=false;
      const {verifyDurableState,...options}=this.nativeUpload;
      const upload=createHostingerTusTransport({...options,authorizeTarget:async(target,binding)=>{
        await hold();
        need(!borrowed&&Object.entries(input).filter(([k])=>k!=='data').every(([k,v])=>target[k]===v)&&target.size_bytes===next.length,'NATIVE_UPLOAD_TARGET_CHANGED');
        const latest=await this.scope(plan.site,plan.path);
        need(latest.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
        const current=await this.snapshot(latest,plan.path);
        need(JSON.stringify(current.meta)===JSON.stringify(plan.before),'BASELINE_CHANGED_AFTER_PLAN');
        need((await this.privateState()).dev===current.parent.dev,'PRIVATE_STATE_NOT_ON_TARGET_FILESYSTEM');
        borrowed=true;
        return {
          target_sha256:binding,approval_consumed:true,baseline_verified:true,root_isolation_verified:true,
          backup_sha256:claim.backup_sha256,backup_durable:old!==null&&evidence.backup_persistence_verified===true,
          assertHeld:async()=>{need(borrowed,'NATIVE_UPLOAD_LEASE_NOT_HELD');await hold();return true},
          // Release only the borrowed handle; dispatcher owns/releases the
          // actual environmental lease after the journal has been synced.
          release:async()=>{need(borrowed,'NATIVE_UPLOAD_LEASE_NOT_HELD');borrowed=false;return true},
          readback:async()=>{
            await hold();
            const currentScope=await this.scope(plan.site,plan.path);need(currentScope.identity===sc.identity,'TARGET_CHANGED_AFTER_PLAN');
            const r=await this.snapshot(currentScope,plan.path);
            need(r.meta&&r.meta.sha256===plan.after.sha256&&r.meta.size===plan.after.size&&r.meta.mode===plan.after.mode&&r.meta.uid===plan.after.uid&&r.meta.gid===plan.after.gid,'NATIVE_UPLOAD_READBACK_OR_MODE_MISMATCH');
            observed=r.meta;
            return {sha256:r.meta.sha256,size_bytes:r.meta.size,exact_bytes_verified:true};
          }
        };
      }});
      const result=await upload(input);
      need(result.status==='NATIVE_UPLOAD_EXACT_READBACK_VERIFIED'&&observed!==null&&!borrowed,'NATIVE_UPLOAD_READBACK_MISMATCH');
      await hold();
      return observed;
    };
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
