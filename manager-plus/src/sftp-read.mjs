import {withLocalStagingTheme} from './local-staging-theme.mjs';
import {validThemeSlug,verifyThemeSnapshot} from './staging-theme-archive.mjs';
import {createHash,timingSafeEqual} from 'node:crypto';
import fs from 'node:fs';
import posix from 'node:path/posix';
import ssh2 from 'ssh2';
import {GateError,need,obj,domain,filePath,publicIPv4,sha} from './security.mjs';
import {providerRoot} from './provider.mjs';
import {CANARY_SITE,CANARY_APPROVAL,executeSftpCanary,approvedMoveCanary,executeSftpMoveCanary} from './sftp-write-canary.mjs';
import {APPROVED_CORE_CSS_PATH,CORE_BUTTONS_FIXTURE,PACKAGE_SAVE_FILE,STAGING_SAVE_FILE} from './authenticated-download-probe.mjs';
import {execFixedWp,wpStagingCommand,parseWpCacheReceipt} from './wp-staging-cache.mjs';

import {ROCKET_TEST7,ROCKET_TEST7_PARENT,purgeTest7RocketHomeFiles} from './wp-rocket-home-files.mjs';

export const EXTENSION_BASELINE_FILES=Object.freeze({
 'wp-content/themes/twentytwentyfive/style.css':'theme_css',
 'wp-content/plugins/plugin-check/readme.txt':'plugin_readme'
});
const SIZE_LIMIT=64*1024, DEADLINE_MS=8000;
const base64=(s,n)=>typeof s==='string'&&s.length<=n&&Buffer.from(s,'base64').toString('base64')===s&&s.length>0;
const keyHash=raw=>createHash('sha256').update(raw).digest();

// The file alternative keeps private material out of the deployment API. The
// directory and key must belong to the running service UID, with no broad ACL.
function protectedKey(dir,slot){
 need(typeof dir==='string'&&/^\/home\/u[0-9]{1,20}\/\.ssh$/.test(dir),'INVALID_SFTP_KEY_DIRECTORY');
 let fd;
 try{
  const owner=process.getuid();
  const d=fs.lstatSync(dir);
  need(fs.realpathSync(dir)===dir&&d.isDirectory()&&d.uid===owner&&(d.mode&0o777)===0o700,'INVALID_SFTP_KEY_DIRECTORY');
  fd=fs.openSync(posix.join(dir,'hmp-staging-sftp-'+slot),fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  const f=fs.fstatSync(fd);
  need(f.isFile()&&f.uid===owner&&f.nlink===1&&(f.mode&0o777)===0o600&&f.size>0&&f.size<=8192,'INVALID_SFTP_PRIVATE_KEY_FILE');
  const bytes=Buffer.alloc(f.size+1);
  need(fs.readSync(fd,bytes,0,bytes.length,0)===f.size,'INVALID_SFTP_PRIVATE_KEY_FILE');
  return bytes.subarray(0,f.size);
 }catch(e){throw e instanceof GateError?e:new GateError('INVALID_SFTP_PRIVATE_KEY_FILE');}
 finally{if(fd!==undefined)fs.closeSync(fd);}
}

export function sftpConfig(env,{readProtectedKey=protectedKey}={}){
 const raw=env.HMP_SFTP_TEST_BINDINGS;
 const additional=env.HMP_SFTP_ADDITIONAL_STAGING_BINDINGS;
 if(raw===undefined||raw===''){need(additional===undefined||additional==='','SFTP_PACKAGE_BINDINGS_REQUIRED');return new Map();}
 need(typeof raw==='string'&&raw.length<=16000,'INVALID_SFTP_CONFIGURATION');
 let rows;try{rows=JSON.parse(raw);}catch{throw new GateError('INVALID_SFTP_CONFIGURATION');}
 need(Array.isArray(rows)&&rows.length<=7,'INVALID_SFTP_CONFIGURATION');
 const out=new Map(), orders=new Set(), keys=new Set(), fingerprints=new Set();
 for(const row of rows){
  obj(row,['site','parent','order','account','root','ip','fingerprint','key_slot','files'],['public_probe_sha256','public_theme_css']);
  const {site,parent,order,account,root,ip,fingerprint,key_slot,files,public_probe_sha256,public_theme_css}=row;
  domain(site);domain(parent);const isPublic=site===parent;
  need(isPublic||site.endsWith('.'+parent),'INVALID_SFTP_TEST_SITE');
  need(Number.isSafeInteger(order)&&order>0&&typeof account==='string'&&/^u[0-9]{1,20}$/.test(account),'INVALID_SFTP_ACCOUNT');
  const siteRoot='/home/'+account+'/domains/'+parent+'/public_html';
  need(isPublic?providerRoot(root)===siteRoot:providerRoot(root).startsWith(siteRoot+'/'),'INVALID_SFTP_TEST_ROOT');
  need(publicIPv4(ip),'INVALID_SFTP_HOST');
  need(typeof fingerprint==='string'&&/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint),'INVALID_SFTP_HOST_KEY');
  const pin=Buffer.from(fingerprint.slice(7)+'=','base64');
  need(pin.toString('base64')===fingerprint.slice(7)+'=','INVALID_SFTP_HOST_KEY');
  need(Number.isSafeInteger(key_slot)&&key_slot>=1&&key_slot<=7&&!keys.has(key_slot)&&!orders.has(order)&&!out.has(site),'DUPLICATE_SFTP_BINDING');
  need(Array.isArray(files)&&files.length>0&&files.length<=8&&new Set(files).size===files.length,'INVALID_SFTP_TEST_FILES');
  for(const name of files)need(filePath(name)&&/\.(txt|md)$/i.test(name),'INVALID_SFTP_TEST_FILE');
  if(isPublic){
   need(files.length===1&&['license.txt','robots.txt'].includes(files[0]),'INVALID_SFTP_PUBLIC_PROBE');
   need(typeof public_probe_sha256==='string'&&/^[a-f0-9]{64}$/.test(public_probe_sha256),'SFTP_PUBLIC_DIGEST_REQUIRED');
  }else need(public_probe_sha256===undefined,'UNEXPECTED_SFTP_PUBLIC_DIGEST');
  const publicCss=new Map();
  if(public_theme_css!==undefined){
   need(isPublic&&Array.isArray(public_theme_css)&&public_theme_css.length<=4,'INVALID_SFTP_PUBLIC_THEME_CSS');
   for(const item of public_theme_css){
    obj(item,['path','sha256']);
    need(typeof item.path==='string'&&/^wp-content\/themes\/[a-z0-9][a-z0-9_-]{0,79}\/assets\/[a-z0-9][a-z0-9_.-]{0,99}\.css$/i.test(item.path)&&filePath(item.path)&&!publicCss.has(item.path),
     'INVALID_SFTP_PUBLIC_THEME_PATH');
    need(typeof item.sha256==='string'&&/^[a-f0-9]{64}$/.test(item.sha256),'SFTP_PUBLIC_DIGEST_REQUIRED');
    publicCss.set(item.path,item.sha256);
   }
  }
  const private64=env['HMP_SFTP_KEY_'+key_slot+'_BASE64'];
  need(!(private64!==undefined&&env.HMP_SFTP_PRIVATE_DIR!==undefined),'AMBIGUOUS_SFTP_KEY_SOURCE');
  if(private64!==undefined)need(base64(private64,12000),'INVALID_SFTP_PRIVATE_KEY');
  const privateKey=private64===undefined?readProtectedKey(env.HMP_SFTP_PRIVATE_DIR,key_slot):Buffer.from(private64,'base64');
  const parsed=ssh2.utils.parseKey(privateKey);
  need(!Array.isArray(parsed)&&parsed?.type==='ssh-ed25519'&&parsed.isPrivateKey(),'INVALID_SFTP_PRIVATE_KEY');
  const id=sha(parsed.getPublicSSH());
  need(!fingerprints.has(id),'REUSED_SFTP_PRIVATE_KEY');
  fingerprints.add(id);orders.add(order);keys.add(key_slot);
  out.set(site,{site,parent,order,account,root,ip,pin,privateKey,files:new Set(files),publicDigest:public_probe_sha256,publicCss});
 }
 if(additional!==undefined&&additional!==''){
  need(typeof additional==='string'&&additional.length<=64000,'INVALID_SFTP_ADDITIONAL_STAGING');
  let extra;try{extra=JSON.parse(additional);}catch{throw new GateError('INVALID_SFTP_ADDITIONAL_STAGING');}
  need(Array.isArray(extra)&&extra.length<=128,'INVALID_SFTP_ADDITIONAL_STAGING');
  const packages=new Map([...out.values()].map(c=>[c.order,c]));
  const occupied=new Set([...out.values()].map(c=>c.root));
  const stages=new Set([...out.values()].filter(c=>c.site!==c.parent).map(c=>c.root));
  for(const row of extra){
   obj(row,['site','parent','order','root','files']);
   const {site,parent,order,root,files}=row;
   domain(site);domain(parent);const base=packages.get(order);
   need(base&&site!==parent&&site.endsWith('.'+parent)&&!out.has(site),'INVALID_SFTP_ADDITIONAL_STAGING');
   const parentRoot='/home/'+base.account+'/domains/'+parent+'/public_html';
   need(providerRoot(root).startsWith(parentRoot+'/')&&!occupied.has(root)&&![...stages].some(r=>r.startsWith(root+'/')||root.startsWith(r+'/')),'INVALID_SFTP_ADDITIONAL_STAGING_ROOT');
   need(Array.isArray(files)&&files.length>0&&files.length<=8&&new Set(files).size===files.length,'INVALID_SFTP_TEST_FILES');
   for(const file of files)need(filePath(file)&&/\.(txt|md)$/i.test(file),'INVALID_SFTP_TEST_FILE');
   occupied.add(root);stages.add(root);
   out.set(site,{site,parent,order,account:base.account,root,ip:base.ip,pin:base.pin,privateKey:base.privateKey,files:new Set(files),publicCss:new Map()});
  }
 }
 return out;
}

function call(sftp,method,...args){
 return new Promise((resolve,reject)=>sftp[method](...args,(err,...v)=>err?reject(new GateError('SFTP_OPERATION_FAILED')):resolve(v)));
}
const one=async(...args)=>(await call(...args))[0];

// The rollout is read-only and rejects duplicate hosting packages, nested or
// production roots, and sites outside the existing approved staging mapping.
export function packageSaveTargets(raw,bindings,staging){
 if(raw===undefined||raw==='')return new Map();
 need(typeof raw==='string'&&raw.length<=2048,'PACKAGE_SAVE_CONFIG_INVALID');
 let rows;try{rows=JSON.parse(raw);}catch{throw new GateError('PACKAGE_SAVE_CONFIG_INVALID');}
 need(Array.isArray(rows)&&rows.length>0&&rows.length<=7,'PACKAGE_SAVE_CONFIG_INVALID');
 const targets=new Map(),orders=new Set();
 for(const name of rows){
  const site=domain(name),b=bindings.get(site),p=staging.get(site);
  need(b&&p&&b.site===site&&p.site===site&&site!==b.parent&&site.endsWith('.'+b.parent)&&
   b.publicDigest===undefined&&p.parent===b.parent&&p.root===b.root&&
   b.root===providerRoot('/home/'+b.account+'/domains/'+b.parent+'/public_html/'+site.split('.')[0])&&
   !orders.has(b.order)&&!targets.has(site),'PACKAGE_SAVE_CONFIG_INVALID');
  orders.add(b.order);targets.set(site,b);
 }
 return targets;
}

export function packageSaveSettings(raw,bindings,staging){
 need(typeof raw==='string'&&raw.length<=8192,'PACKAGE_SAVE_CONFIG_INVALID');
 let rows;try{rows=JSON.parse(raw);}catch{throw new GateError('PACKAGE_SAVE_CONFIG_INVALID');}
 const isSelection=row=>row!==null&&typeof row==='object'&&!Array.isArray(row)&&row.fixture==='pinned-core-css-selection';
 if(Array.isArray(rows)&&rows.length>0&&rows.length<=7&&rows.every(isSelection)){
  const targets=packageSaveTargets(JSON.stringify(rows.map(row=>row.site)),bindings,staging),approvedCss=new Map();
  for(const row of rows){
   obj(row,['files','fixture','site'],['type']);
   const type=row.type===undefined&&rows.length===1?'other':row.type;
   need(['other','wordpress'].includes(type)&&Array.isArray(row.files)&&row.files.length>=2&&row.files.length<=6,'PACKAGE_SAVE_CONFIG_INVALID');
   const files=new Map();
   for(const rule of row.files){
    obj(rule,['path','sha256','size']);
    need(typeof rule.path==='string'&&APPROVED_CORE_CSS_PATH.test(rule.path)&&!files.has(rule.path)&&
     typeof rule.sha256==='string'&&rule.sha256.length===64&&/^[0-9a-f]{64}$/.test(rule.sha256)&&Number.isSafeInteger(rule.size)&&
     rule.size>0&&rule.size<=32768,'PACKAGE_SAVE_CONFIG_INVALID');
    files.set(rule.path,Object.freeze({size:rule.size,sha256:rule.sha256}));
   }
   approvedCss.set(row.site,Object.freeze({type,files}));
  }
  return {targets,coreButtons:false,approvedCss};
 }
 const fixed=Array.isArray(rows)&&rows.length===1&&rows[0]!==null&&typeof rows[0]==='object';
 if(fixed){
  const row=rows[0];
  need(!Array.isArray(row)&&Object.keys(row).sort().join(',')==='fixture,site'&&typeof row.site==='string'&&
   row.fixture===CORE_BUTTONS_FIXTURE.selector,'PACKAGE_SAVE_CONFIG_INVALID');
  return {targets:packageSaveTargets(JSON.stringify([row.site]),bindings,staging),coreButtons:true};
 }
 return {targets:packageSaveTargets(raw,bindings,staging),coreButtons:false};
}

export function createSftpReader({bindings,provider,clientFactory=()=>new ssh2.Client(),canaryEnabled=false,moveCanaryEnabled=false,moveCanarySite=CANARY_SITE,extensionBaselineEnabled=false,packageDownloadTargets=new Map(),packageCoreButtons=false,packageApprovedCss,wpCacheTargets=new Map(),rocketTest7Enabled=false,rocketHomeEnabled=false,themeArchiveScope}){
 let localThemeBusy=false;
 let busy=false,canaryAttempted=false,moveAttempted=false,rocketTest7Attempted=false,rocketHomeInFlight=false,rocketHomeNeedsCheck=false,rocketHomeLast=0;
 async function verifySite(site,conf,requiredType){
  const verified=await provider.resolve(site);
  need(verified?.domain===site&&verified.parent===conf.parent&&verified.order===conf.order&&verified.account===conf.account&&verified.root===conf.root&&(!requiredType||verified.type===requiredType),'SFTP_SCOPE_MISMATCH');
 }
 async function session(site,conf,operation,deadline=DEADLINE_MS,execChannel=false,requiredType){
  await verifySite(site,conf,requiredType);
  need(!busy,'SFTP_BUSY');busy=true;
  let client,timer,ended=false;
  try{
   client=clientFactory();
   const workload=new Promise((resolve,reject)=>{
    client.on('error',()=>reject(new GateError('SFTP_CONNECTION_FAILED')));
    client.on('close',()=>{if(!ended)reject(new GateError('SFTP_CONNECTION_CLOSED'));});
    client.once('ready',()=>{
     if(execChannel){Promise.resolve().then(()=>operation(client)).then(resolve,reject);return;}
     client.sftp((err,sftp)=>{
      if(err){reject(new GateError('SFTP_UNAVAILABLE'));return;}
      Promise.resolve().then(()=>operation(sftp)).then(resolve,reject);
     });
    });
    client.connect({host:conf.ip,port:65002,username:conf.account,privateKey:conf.privateKey,
     readyTimeout:DEADLINE_MS,algorithms:{serverHostKey:['ssh-ed25519']},
     hostVerifier:raw=>Buffer.isBuffer(raw)&&timingSafeEqual(keyHash(raw),conf.pin)});
   });
   const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>reject(new GateError('SFTP_TIMEOUT')),deadline);});
   return await Promise.race([workload,timeout]);
  }catch(e){throw e instanceof GateError?e:new GateError('SFTP_CONNECTION_FAILED');}
  finally{ended=true;clearTimeout(timer);client?.destroy();busy=false;}
 }
 const rocketBinding=identity=>{
  const old=bindings.get('test.'+ROCKET_TEST7_PARENT);
  if(!old||old.parent!==ROCKET_TEST7_PARENT||old.publicDigest!==undefined||old.root!=='/home/'+old.account+'/domains/'+old.parent+'/public_html/test')return;
  const conf={...old,root:old.root+'7'};
  if(identity?.domain===ROCKET_TEST7&&identity.parent===conf.parent&&identity.order===conf.order&&identity.account===conf.account&&
     identity.root===conf.root&&identity.relativeRoot==='test7'&&identity.type==='wordpress')return conf;
 };
 return {
  configured:site=>bindings.has(site),
  async verifyStagingThemeArchive(site,saveVerified,vaultSignal){
   const c=bindings.get(site),scope=themeArchiveScope;
   need(scope?.site===site&&validThemeSlug(scope.slug)&&c?.site===site&&c.parent===scope.parent&&site==='test.'+c.parent&&
    c.publicDigest===undefined&&c.root==='/home/'+c.account+'/domains/'+c.parent+'/public_html/test','THEME_ARCHIVE_NOT_AUTHORIZED');
   const snapshot=(remote)=>{
    const limit=AbortSignal.timeout(80000);
    return verifyThemeSnapshot(remote,c.root,{signal:vaultSignal?AbortSignal.any([limit,vaultSignal]):limit,saveVerified,site,slug:scope.slug});
   };
   if(scope.transport==='local'){
    await verifySite(site,c,'wordpress');
    need(!localThemeBusy,'THEME_LOCAL_BUSY');localThemeBusy=true;
    try{return {...await withLocalStagingTheme(c.root,scope.slug,snapshot),source_transport:'local_read_only'};}
    finally{localThemeBusy=false;}
   }
   return session(site,c,snapshot,85000,false,'wordpress');
  },
  rocketHomeConfigured:identity=>rocketHomeEnabled&&!rocketHomeNeedsCheck&&Boolean(rocketBinding(identity)),
  async clearRocketHome(site){
   need(rocketHomeEnabled&&site===ROCKET_TEST7&&!rocketHomeNeedsCheck,'ROCKET_HOME_NOT_AUTHORIZED_OR_REQUIRES_CHECK');
   need(!rocketHomeInFlight&&Date.now()-rocketHomeLast>=60000,'ROCKET_HOME_IN_PROGRESS_OR_COOLDOWN');
   rocketHomeInFlight=true;
   try{
    const identity=await provider.resolve(site),conf=rocketBinding(identity);
    need(conf,'SFTP_SCOPE_MISMATCH');
    const active=await provider.inspectCache(identity);
    need(active.cache_plugins?.some(x=>x.id==='wp-rocket'&&x.status==='active'),'ROCKET_TEST7_NOT_ACTIVE');
    rocketHomeLast=Date.now();
    return await session(site,conf,s=>purgeTest7RocketHomeFiles(s,conf.root),17000,false,'wordpress');
   }catch(e){
    if(['SFTP_CONNECTION_CLOSED','SFTP_CONNECTION_FAILED','SFTP_TIMEOUT','ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY'].includes(e?.code)){
     rocketHomeNeedsCheck=true;
     throw new GateError('ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY');
    }
    throw e;
   }finally{rocketHomeInFlight=false;}
  },
  async withStagingSession(site,operation){
   const conf=bindings.get(site);
   need(conf&&conf.parent!==site&&conf.publicDigest===undefined,'STAGING_SFTP_ONLY');
   return session(site,conf,sftp=>operation(sftp,conf.root),17000);
  },
  async purgeTest7RocketHome(site){
   need(rocketTest7Enabled&&site===ROCKET_TEST7&&!rocketTest7Attempted,'ROCKET_TEST7_NOT_AUTHORIZED_OR_ALREADY_ATTEMPTED');
   const old=bindings.get('test.'+ROCKET_TEST7_PARENT);
   need(old?.parent===ROCKET_TEST7_PARENT&&old.publicDigest===undefined&&old.root==='/home/'+old.account+'/domains/'+old.parent+'/public_html/test','ROCKET_TEST7_PACKAGE_NOT_BOUND');
   const conf={...old,root:old.root+'7'};
   const identity=await provider.resolve(site);
   need(identity?.domain===site&&identity.parent===old.parent&&identity.order===old.order&&identity.account===old.account&&identity.root===conf.root&&identity.relativeRoot==='test7'&&identity.type==='wordpress','SFTP_SCOPE_MISMATCH');
   const active=await provider.inspectCache(identity);
   need(active.cache_plugins?.some(x=>x.id==='wp-rocket'&&x.status==='active'),'ROCKET_TEST7_NOT_ACTIVE');
   need(!rocketTest7Attempted,'ROCKET_TEST7_NOT_AUTHORIZED_OR_ALREADY_ATTEMPTED');
   rocketTest7Attempted=true;
   try{return await session(site,conf,s=>purgeTest7RocketHomeFiles(s,conf.root),17000,false,'wordpress');}
   catch(e){
    if(['SFTP_CONNECTION_CLOSED','SFTP_CONNECTION_FAILED','SFTP_TIMEOUT'].includes(e?.code))
     throw new GateError('ROCKET_HOME_CHECK_RESULT_DO_NOT_RETRY');
    throw e;
   }
  },
  async stagingWpCache(site,phase){
   const conf=bindings.get(site),target=wpCacheTargets.get(site);
   need(conf&&target&&conf.parent!==site&&conf.publicDigest===undefined&&conf.parent===target.parent&&
    conf.order===target.order&&conf.root===target.root&&
    (phase==='probe'||phase==='elementor_css'&&phase===target.mode),'WP_CACHE_SCOPE_NOT_AUTHORIZED');
   const {command}=wpStagingCommand(site,conf.root,phase);
   const stdout=await session(site,conf,client=>execFixedWp(client,command),17000,true);
   return parseWpCacheReceipt(stdout,phase);
  },
  async read(site,file){
   domain(site);filePath(file);
   const conf=bindings.get(site);
   const cssDigest=conf?.publicCss?.get(file);
   need(conf&&(conf.files.has(file)||cssDigest!==undefined),'SFTP_TEST_FILE_NOT_ALLOWED');
   const result=await session(site,conf,sftp=>readExact(sftp,conf.root,file));
   if(cssDigest!==undefined){
    need(result.sha256===cssDigest,'SFTP_PUBLIC_DIGEST_MISMATCH');
    return {...result,source:'sftp_public_theme_css_exact_read_only',encoding:'utf-8',exact_bytes_verified:true};
   }
   if(conf.publicDigest!==undefined){
    need(result.sha256===conf.publicDigest,'SFTP_PUBLIC_DIGEST_MISMATCH');
    return {path:result.path,size_bytes:result.size_bytes,sha256:result.sha256,source:'sftp_public_probe_read_only'};
   }
   return result;
  },
  async readPackageDownloadLicense(site,selected){
   const conf=packageDownloadTargets.get(site);
   need(conf&&bindings.get(site)===conf,'PACKAGE_SAVE_SITE_NOT_ALLOWED');
   const css=packageApprovedCss?.get(site),rule=css?.files.get(selected);
   need(packageApprovedCss?rule&&typeof selected==='string'&&APPROVED_CORE_CSS_PATH.test(selected)&&['other','wordpress'].includes(css.type):selected===undefined,'PACKAGE_SAVE_FILE_NOT_ALLOWED');
   if(rule)return session(site,conf,async sftp=>{
    const f=await readExact(sftp,conf.root,selected,true);
    need(f.size_bytes===rule.size&&f.sha256===rule.sha256,'PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED');
    return f;
   },DEADLINE_MS,false,css.type);
   if(!packageCoreButtons)return session(site,conf,sftp=>readExact(sftp,conf.root,PACKAGE_SAVE_FILE,true),DEADLINE_MS,false,'wordpress');
   need(packageDownloadTargets.size===1,'PACKAGE_SAVE_CONFIG_INVALID');
   return session(site,conf,async sftp=>{
    const f=await readExact(sftp,conf.root,CORE_BUTTONS_FIXTURE.path,true);
    need(f.size_bytes===CORE_BUTTONS_FIXTURE.size&&f.sha256===CORE_BUTTONS_FIXTURE.sha256,'PACKAGE_SAVE_CORE_FIXTURE_UNVERIFIED');
    return f;
   },DEADLINE_MS,false,'other');
  },
  async readConcept4DownloadCss(){
   const conf=bindings.get(CANARY_SITE);
   need(conf&&conf.parent==='concept-webactueel-4.com'&&conf.publicDigest===undefined&&
    conf.root===providerRoot('/home/'+conf.account+'/domains/'+conf.parent+'/public_html/test'),'CANARY_STAGING_ONLY');
   return session(CANARY_SITE,conf,sftp=>readExact(sftp,conf.root,STAGING_SAVE_FILE,true));
  },
  async inspectExtensionBaseline(site,file){
   need(extensionBaselineEnabled&&site===CANARY_SITE,'EXTENSION_BASELINE_NOT_ENABLED');
   need(typeof file==='string'&&Object.hasOwn(EXTENSION_BASELINE_FILES,file),'EXTENSION_BASELINE_PATH_NOT_ALLOWED');
   const conf=bindings.get(site);
   need(conf&&conf.parent==='concept-webactueel-4.com'&&conf.publicDigest===undefined&&
    conf.root===providerRoot('/home/'+conf.account+'/domains/'+conf.parent+'/public_html/test'),'CANARY_STAGING_ONLY');
   const x=await session(site,conf,sftp=>readExact(sftp,conf.root,file,true));
   return {status:'STAGING_EXTENSION_BASELINE_VERIFIED',site,path:file,kind:EXTENSION_BASELINE_FILES[file],
    size_bytes:x.size_bytes,sha256:x.sha256,mode:x.mode,ownership_verified:true,exact_bytes_verified:true,website_changed:false};
  },
  async runMoveCanary(site,approval){
   need(moveCanaryEnabled&&site===moveCanarySite&&approvedMoveCanary(site,approval),'MOVE_CANARY_APPROVAL_REQUIRED');
   const conf=bindings.get(site);
   need(conf&&site==='test.'+conf.parent&&conf.publicDigest===undefined&&
    conf.root===providerRoot('/home/'+conf.account+'/domains/'+conf.parent+'/public_html/test'),'CANARY_STAGING_ONLY');
   need(!moveAttempted,'CANARY_ALREADY_ATTEMPTED');moveAttempted=true;
   try{return await session(site,conf,sftp=>executeSftpMoveCanary(sftp,conf.root,approval,site),19000);}
   catch(e){if(['SFTP_TIMEOUT','SFTP_CONNECTION_CLOSED','SFTP_CONNECTION_FAILED'].includes(e?.code))throw new GateError('MOVE_CANARY_STOPPED_CHECK_OWN_FIXTURE');throw e;}
  },
  async runCanary(site,approval){
   need(canaryEnabled&&site===CANARY_SITE&&approval===CANARY_APPROVAL,'CANARY_APPROVAL_REQUIRED');
   const conf=bindings.get(site);
   need(conf&&conf.parent!==site&&conf.publicDigest===undefined&&conf.root.endsWith('/public_html/test'),'CANARY_STAGING_ONLY');
   need(!canaryAttempted,'CANARY_ALREADY_ATTEMPTED');canaryAttempted=true;
   try{return await session(site,conf,sftp=>executeSftpCanary(sftp,conf.root,approval),19000);}
   catch(e){if(['SFTP_TIMEOUT','SFTP_CONNECTION_CLOSED','SFTP_CONNECTION_FAILED'].includes(e?.code))throw new GateError('CANARY_STOPPED_CHECK_OWN_FIXTURE');throw e;}
  }
 };
}

async function assertPath(sftp,root,file){
 need(await one(sftp,'realpath',root)===root,'SFTP_ROOT_MISMATCH');
 let cursor=root;
 const parts=file.split('/');
 for(const [i,part] of parts.entries()){
  cursor=posix.join(cursor,part);
  const attr=await one(sftp,'lstat',cursor);
  need(i===parts.length-1?attr.isFile():attr.isDirectory(),'SFTP_UNSAFE_PATH');
 }
 need(await one(sftp,'realpath',cursor)===cursor,'SFTP_UNSAFE_PATH');
 return cursor;
}
async function readExact(sftp,root,file,strictMetadata=false){
 const remote=await assertPath(sftp,root,file);
 const rootAttrs=strictMetadata?await one(sftp,'lstat',root):null;
 const first=strictMetadata?await one(sftp,'lstat',remote):null;
 const sameSafe=(a,b)=>a.isFile()&&a.uid===b.uid&&a.gid===b.gid&&a.mode===b.mode&&a.size===b.size&&a.mtime===b.mtime;
 if(strictMetadata)need(rootAttrs?.isDirectory()&&Number.isSafeInteger(rootAttrs.uid)&&first?.isFile()&&
  first.uid===rootAttrs.uid&&Number.isSafeInteger(first.gid)&&[0o600,0o644].includes(first.mode&0o7777)&&Number.isSafeInteger(first.mtime),'EXTENSION_BASELINE_FILE_METADATA_UNVERIFIED');
 const handle=await one(sftp,'open',remote,'r');
 try{
  const before=await one(sftp,'fstat',handle);
  need(before.isFile()&&Number.isSafeInteger(before.size)&&before.size>=0&&before.size<=SIZE_LIMIT,'SFTP_FILE_TOO_LARGE_OR_NOT_REGULAR');
  if(strictMetadata)need(sameSafe(before,first),'SFTP_READ_CHANGED');
  const bytes=Buffer.alloc(before.size);
  for(let offset=0;offset<bytes.length;){
   const want=Math.min(16384,bytes.length-offset);
   const [n]=await call(sftp,'read',handle,bytes,offset,want,offset);
   need(Number.isSafeInteger(n)&&n>0&&n<=want,'SFTP_INCOMPLETE_READ');
   offset+=n;
  }
  const after=await one(sftp,'fstat',handle), current=await one(sftp,'lstat',remote);
  await assertPath(sftp,root,file);
  need([after,current].every(a=>a.isFile()&&a.size===before.size&&a.mtime===before.mtime),'SFTP_READ_CHANGED');
  if(strictMetadata)need(sameSafe(after,first)&&sameSafe(current,first),'SFTP_READ_CHANGED');
  let content;try{content=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}catch{throw new GateError('SFTP_FILE_NOT_UTF8');}
  return {path:file,content,size_bytes:bytes.length,sha256:sha(bytes),source:'sftp_exact_read_only',...(strictMetadata?{mode:(first.mode&0o7777).toString(8).padStart(4,'0')}:{})};
 }finally{await one(sftp,'close',handle);}
}
