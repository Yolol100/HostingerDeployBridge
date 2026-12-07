import {stagingPolicies} from './core.mjs';
import {domain,need,obj} from './security.mjs';
import {ExactStagingThemeCssStorage} from './sftp-stage-storage.mjs';

const SLUG=/^[a-z0-9][a-z0-9-]{0,62}$/;
const HASH=/^[a-f0-9]{64}$/;

// Profiles never grant access by themselves. They only narrow existing, verified
// owner-bound WordPress staging connections to one source and one inactive copy.
export function configureThemeCopyProfiles(rows,{enabled=false,bindings,policies,fixtureOnlySites,legacySite}){
  need(Array.isArray(rows)&&rows.length<=32,'INVALID_THEME_COPY_PROFILES');
  if(!enabled)return new Map();
  const out=new Map(),roots=new Set();
  for(const row of rows){
    obj(row,['site','theme','source_sha256']);
    const site=domain(row.site), b=bindings.get(site), p=policies.get(site);
    need(site===row.site&&site!==legacySite&&!out.has(site)&&
      typeof row.theme==='string'&&SLUG.test(row.theme)&&typeof row.source_sha256==='string'&&HASH.test(row.source_sha256)&&
      b&&b.parent!==site&&b.publicDigest===undefined&&site.endsWith('.'+b.parent)&&
      fixtureOnlySites.has(site)&&p?.site===site&&p.parent===b.parent&&p.root===b.root&&p.allowCreate&&
      !p.allowCache&&p.prefixes.length===1&&p.prefixes[0]==='hmp-file-lifecycle'&&!roots.has(b.root),'INVALID_THEME_COPY_PROFILE');
    const rootPrefix='/home/'+b.account+'/domains/'+b.parent+'/public_html/';
    const relativeRoot=b.root.startsWith(rootPrefix)?b.root.slice(rootPrefix.length):'';
    need(/^[a-z0-9][a-z0-9_-]{0,62}$/.test(relativeRoot),'INVALID_THEME_COPY_PROFILE_ROOT');
    const path='wp-content/themes/'+row.theme+'/style.css';
    const pin=Object.freeze({site,parent:b.parent,account:b.account,order:b.order,root:b.root,relativeRoot,path});
    roots.add(b.root);
    out.set(site,Object.freeze({pin,sourceSha256:row.source_sha256,
      readPolicies:stagingPolicies([{...p,prefixes:[path],allowCreate:false,allowCache:false}])}));
  }
  return out;
}

export function createThemeCopyReaders(profiles,{transport,provider,stateDir}){
  return new Map([...profiles].map(([site,p])=>[site,Object.freeze({
    sourceSha256:p.sourceSha256,
    reader:new ExactStagingThemeCssStorage({pin:p.pin,policies:p.readPolicies,transport,provider,stateDir,enabled:true})
  })]));
}
