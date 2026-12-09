import {ExtensionCommentStorage} from './sftp-stage-storage.mjs';
import {ScopedStorage,stagingPolicies} from './core.mjs';
import {domain,relative,obj,need,sha} from './security.mjs';

export const WP_FILE_TOOLS=Object.freeze([
 'list_staging_wp_files','read_staging_wp_file_segment','prepare_staging_wp_file',
 'prepare_staging_wp_patch','apply_staging_wp_file_plan','rollback_staging_wp_file_plan','staging_wp_file_plan_status'
]);
const ROOTS=['wp-content/themes','wp-content/plugins'];
const HASH=/^[a-f0-9]{64}$/;
const TEXT=/\.(php|css|js|mjs|cjs|ts|tsx|jsx|html|htm|json|webmanifest|xml|svg|scss|sass|less|po|pot|twig|tpl|mustache|hbs|mdx|txt|md|map)$/i;
const SENSITIVE=new Set(['auth.json','auth.php','authorization.json','token.json','tokens.json','api-key.json','api-keys.json','service-account.json','oauth.json','private-key.json','credentials.php','secrets.php']);
const MAX=1024*1024, FULL=96*1024, SEGMENT=8192, PATCH=64*1024;
const inside=(base,p)=>p===base||p.startsWith(base+'/');
const exactHash=v=>typeof v==='string'&&HASH.test(v);
function wpPath(p,dir=false){
 relative(p);
 need(!p.split('/').some(part=>SENSITIVE.has(part.toLowerCase())),'WP_SENSITIVE_PATH_NOT_ALLOWED');
 need(ROOTS.some(r=>inside(r,p)),'WP_EXTENSION_PATH_ONLY');
 if(!dir)need(TEXT.test(p)&&ROOTS.some(r=>p.startsWith(r+'/')),'WP_TEXT_FILE_ONLY');
 return p;
}
function exactText(data){
 need(Buffer.isBuffer(data)&&data.length<=MAX,'WP_FILE_MISSING_OR_TOO_LARGE');
 let text;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data);}catch{}
 need(typeof text==='string'&&!text.includes('\0')&&Buffer.from(text).equals(data),'NOT_EXACT_UTF8');
 return text;
}
function inputBytes(text,max){
 need(typeof text==='string'&&Buffer.byteLength(text)<=max,'WP_TEXT_PAYLOAD_LIMIT');
 const data=Buffer.from(text);need(exactText(data)===text,'NOT_EXACT_UTF8');return data;
}
function rpc(s,method,...args){return new Promise((resolve,reject)=>{
 need(typeof s[method]==='function','SFTP_SERVER_CAPABILITY_UNAVAILABLE');
 s[method](...args,(e,...r)=>e?reject(e):resolve(r[0]));
});}

// Enrollment is private operator configuration per independently mapped staging
// site, not per theme, plugin, path or edit. Default off. No production binding.
export function createStagingWordPressFiles(names,{enabled,bindings,policies,orders,transport,provider,stateDir,now}){
 need(Array.isArray(names)&&names.length<=135&&new Set(names).size===names.length,'INVALID_WP_FILE_SITE_CONFIG');
 if(names.length===0)return undefined;
 need(enabled===true&&transport&&provider&&typeof stateDir==='string','WP_FILE_SITE_CONFIG_DISABLED');
 const pins=new Map(),rows=[];
 for(const name of names){
  const site=domain(name),b=bindings.get(site),p=policies.get(site);
  need(b&&p&&p.site===site&&site!==b.parent&&site.endsWith('.'+b.parent)&&
   b.publicDigest===undefined&&p.parent===b.parent&&p.root===b.root&&
   Number.isSafeInteger(b.order)&&orders.includes(b.order)&&/^u[0-9]{1,20}$/.test(b.account),'INVALID_WP_FILE_SITE_CONFIG');
  const parentRoot='/home/'+b.account+'/domains/'+b.parent+'/public_html';
  need(b.root.startsWith(parentRoot+'/'),'INVALID_WP_FILE_SITE_CONFIG');
  const relativeRoot=b.root.slice(parentRoot.length+1);
  need(/^[a-z0-9][a-z0-9_-]{0,62}$/.test(relativeRoot)&&
   !['wp-content','wp-admin','wp-includes','hmp-file-lifecycle'].includes(relativeRoot),'INVALID_WP_FILE_SITE_CONFIG');
  pins.set(site,Object.freeze({site,parent:b.parent,account:b.account,order:b.order,root:b.root,parentRoot,relativeRoot}));
  rows.push({site,parent:b.parent,root:b.root,prefixes:ROOTS,allowCreate:false,allowCache:false});
 }
 return new WordPressFiles({pins,transport,provider,stateDir,now,enabled:true,policies:stagingPolicies(rows)});
}

class WordPressFiles extends ExtensionCommentStorage{
 constructor({pins,...options}){super(options);this.pins=new Map(pins);}
 byteLimit(){return MAX;}
 matches(r){
  const p=this.pins.get(r?.domain);
  return Boolean(p&&r.type==='wordpress'&&r.parent===p.parent&&r.account===p.account&&r.order===p.order&&
   r.root===p.root&&r.parentRoot===p.parentRoot&&r.relativeRoot===p.relativeRoot);
 }
 async scope(site,rel=null){
  need(this.enabled&&this.pins.has(site),'WP_FILE_SITE_NOT_AUTHORIZED');
  if(rel!==null)wpPath(rel);
  const sc=await ScopedStorage.prototype.scope.call(this,site,null);
  if(rel!==null){wpPath(rel);need(sc.policy.prefixes.some(p=>inside(p,rel)),'FILE_OUTSIDE_APPROVED_PREFIX');}
  need(this.matches(sc.site),'WP_FILE_SITE_MAPPING_CHANGED');
  return sc;
 }
 planPartition(site,rel){
  need(this.pins.has(site),'WP_FILE_SITE_NOT_AUTHORIZED');wpPath(rel);
  // Separate bounded journal per enrolled site, no borrowing of legacy plans.
  return {name:'wp-file-'+sha(Buffer.from(site)).slice(0,32),limit:8};
 }
 async list(args){
  obj(args,['site','directory'],['offset','limit']);
  const directory=wpPath(args.directory,true),offset=args.offset??0,limit=args.limit??100;
  need(Number.isSafeInteger(offset)&&offset>=0&&Number.isSafeInteger(limit)&&limit>=1&&limit<=250,'INVALID_WP_FILE_PAGE');
  const sc=await this.scope(args.site);await this.privateState();
  need(sc.policy.prefixes.some(p=>inside(p,directory)),'FILE_OUTSIDE_APPROVED_PREFIX');
  return this.transport.withStagingSession(args.site,async(s,root)=>{
   need(root===sc.site.root,'TARGET_CHANGED_AFTER_PLAN');
   const parent=await this.assertDirectories(s,root,directory+'/placeholder.txt');
   const entries=await rpc(s,'readdir',root+'/'+directory);
   need(Array.isArray(entries)&&entries.length<=5000,'WP_FILE_DIRECTORY_LIMIT');
   const seen=new Set(),items=[];
   for(const entry of entries){
    const name=entry?.filename,a=entry?.attrs;
    if(typeof name!=='string'||name.includes('/')||seen.has(name))continue;
    seen.add(name);const path=directory+'/'+name;
    try{wpPath(path,true);}catch{continue;}
    if(!a||a.uid!==parent.uid)continue;
    if(a.isDirectory?.()&&(a.mode&0o7022)===0){items.push({name,path,type:'directory'});continue;}
    if(!a.isFile?.()||(a.mode&0o7777)!==0o644||!Number.isSafeInteger(a.size)||a.size<0||a.size>MAX)continue;
    try{wpPath(path);}catch{continue;}
    items.push({name,path,type:'text_file',size_bytes:a.size});
   }
   items.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
   const page=items.slice(offset,offset+limit),next=offset+page.length;
   return {site:args.site,directory,items:page,total_eligible:items.length,next_offset:next<items.length?next:null,
    metadata_only:true,exact_file_preflight_required:true,website_changed:false};
  });
 }
 async readSegment(args){
  obj(args,['site','path','offset'],['expected_sha256']);
  wpPath(args.path);
  need(Number.isSafeInteger(args.offset)&&args.offset>=0&&
   (args.offset===0&&args.expected_sha256===undefined||exactHash(args.expected_sha256)),'INVALID_WP_FILE_SEGMENT');
  const sc=await this.scope(args.site,args.path),snap=await this.snapshot(sc,args.path);
  exactText(snap.data);const {data,meta}=snap,start=args.offset;
  need(args.expected_sha256===undefined||args.expected_sha256===meta.sha256,'BASELINE_DIGEST_MISMATCH');
  const continuation=i=>i<data.length&&(data[i]&0xc0)===0x80;
  need((start<data.length&&!continuation(start))||(start===0&&data.length===0),'INVALID_WP_FILE_SEGMENT');
  let end=Math.min(start+SEGMENT,data.length);while(continuation(end))end--;
  const chunk=data.subarray(start,end);
  return {site:args.site,path:args.path,sha256:meta.sha256,size_bytes:data.length,offset:start,
   chunk_sha256:sha(chunk),chunk_size_bytes:chunk.length,next_offset:end<data.length?end:null,
   content:exactText(chunk),exact_bytes_verified:true,website_changed:false};
 }
 async validatePreparation(sc,state,old){await super.validatePreparation(sc,state,old);exactText(old.data);}
 async prepare(subject,site,path,operation,data,expected){
  wpPath(path);need(operation==='replace'&&Buffer.isBuffer(data)&&data.length>0&&data.length<=MAX&&exactHash(expected),'WP_REPLACE_ONLY');
  exactText(data);
  const plan=await super.prepare(subject,site,path,operation,data,expected);
  return {...plan,backup_verified:true,website_changed:false};
 }
 async prepareText(subject,args){
  obj(args,['site','path','expected_sha256','expected_after_sha256','text']);
  wpPath(args.path);
  const data=inputBytes(args.text,FULL);
  need(exactHash(args.expected_after_sha256)&&sha(data)===args.expected_after_sha256,'WP_CANDIDATE_DIGEST_MISMATCH');
  return this.prepare(subject,args.site,args.path,'replace',data,args.expected_sha256);
 }
 async preparePatch(subject,args){
  obj(args,['site','path','expected_sha256','expected_after_sha256','edits']);
  wpPath(args.path);
  need(exactHash(args.expected_sha256)&&exactHash(args.expected_after_sha256),'BASELINE_DIGEST_REQUIRED');
  need(Array.isArray(args.edits)&&args.edits.length>=1&&args.edits.length<=32,'INVALID_WP_PATCH');
  let budget=0;
  for(const edit of args.edits){
   obj(edit,['before','after']);const a=inputBytes(edit.before,PATCH),b=inputBytes(edit.after,PATCH);
   budget+=a.length+b.length;need(a.length>0&&edit.before!==edit.after&&budget<=PATCH,'INVALID_WP_PATCH');
  }
  const sc=await this.scope(args.site,args.path),snap=await this.snapshot(sc,args.path);
  const original=exactText(snap.data);
  need(snap.meta.sha256===args.expected_sha256,'BASELINE_DIGEST_MISMATCH');
  // All anchors refer to the same original. No fuzzy matching, no cascading
  // replacements, no search-and-replace across files, no executable operations.
  const ranges=args.edits.map(e=>{
   const start=original.indexOf(e.before);
   need(start>=0&&original.indexOf(e.before,start+1)===-1,'WP_PATCH_ANCHOR_NOT_UNIQUE');
   return {start,end:start+e.before.length,after:e.after};
  }).sort((a,b)=>a.start-b.start);
  for(let i=1;i<ranges.length;i++)need(ranges[i-1].end<=ranges[i].start,'WP_PATCH_OVERLAP');
  let output='',at=0;for(const r of ranges){output+=original.slice(at,r.start)+r.after;at=r.end;}
  output+=original.slice(at);
  const data=inputBytes(output,MAX);
  need(sha(data)===args.expected_after_sha256,'WP_CANDIDATE_DIGEST_MISMATCH');
  const plan=await this.prepare(subject,args.site,args.path,'replace',data,args.expected_sha256);
  return {...plan,verified_edits:ranges.length};
 }
 async load(subject,args){
  obj(args,['plan_id','approval_sha256','site','path']);wpPath(args.path);
  const x=await super.load(subject,args);
  need(x.plan.operation==='replace'&&x.plan.before&&x.plan.after,'WP_REPLACE_ONLY');
  exactText(x.old);exactText(x.next);return x;
 }
}
