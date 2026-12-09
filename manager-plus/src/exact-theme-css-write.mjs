import {ExactStagingThemeCssStorage} from './sftp-stage-storage.mjs';
import {need,obj,sha} from './security.mjs';

const HASH=/^[a-f0-9]{64}$/;
export const EXACT_CSS_WRITE_ACTIONS=Object.freeze(['prepare_text_change','apply_file_plan','rollback_file_plan','file_plan_status']);

// Opt-in for the existing, independently pinned staging reader only. The
// approved byte digests are operator configuration, never supplied by a caller.
export function createApprovedThemeCssWriter(reader,approval){
 if(approval===null||approval===undefined)return undefined;
 need(reader instanceof ExactStagingThemeCssStorage&&reader.enabled===true,'EXACT_THEME_CSS_WRITE_CONFIG');
 obj(approval,['site','path','before_sha256','after_sha256']);
 need(approval.site===reader.pin.site&&approval.path===reader.pin.path&&
  typeof approval.before_sha256==='string'&&HASH.test(approval.before_sha256)&&
  typeof approval.after_sha256==='string'&&HASH.test(approval.after_sha256)&&
  approval.before_sha256!==approval.after_sha256,'EXACT_THEME_CSS_WRITE_CONFIG');
 return new ApprovedThemeCssStorage({reader,approval});
}

class ApprovedThemeCssStorage extends ExactStagingThemeCssStorage{
 constructor({reader,approval}){
  super({pin:reader.pin,transport:reader.transport,provider:reader.provider,
   policies:reader.policies,stateDir:reader.stateDir,enabled:true,now:reader.now});
  this.approval=Object.freeze({...approval});
 }
 planPartition(site,rel){
  need(site===this.pin.site&&rel===this.pin.path,'EXACT_THEME_CSS_SCOPE');
  return {name:'exact-css-write-'+sha(Buffer.from(site+'\n'+rel)).slice(0,32),limit:4};
 }
 async validatePreparation(sc,state,old){
  await super.validatePreparation(sc,state,old);
  this.exactUtf8(old.data);
  need(old.meta?.sha256===this.approval.before_sha256,'BASELINE_DIGEST_MISMATCH');
 }
 async prepareText(subject,args){
  obj(args,['site','path','expected_sha256','text']);
  need(typeof args.text==='string'&&Buffer.byteLength(args.text)>0&&
   Buffer.byteLength(args.text)<=this.byteLimit(),'EXACT_THEME_CSS_PAYLOAD_LIMIT');
  const data=Buffer.from(args.text);
  need(this.exactUtf8(data)===args.text,'NOT_EXACT_UTF8');
  return this.prepare(subject,args.site,args.path,'replace',data,args.expected_sha256);
 }
 async prepare(subject,site,rel,operation,data,expected){
  need(site===this.pin.site&&rel===this.pin.path,'EXACT_THEME_CSS_SCOPE');
  need(operation==='replace'&&Buffer.isBuffer(data)&&data.length>0&&data.length<=this.byteLimit(),
   'EXACT_THEME_CSS_REPLACE_ONLY');
  this.exactUtf8(data);
  need(expected===this.approval.before_sha256&&sha(data)===this.approval.after_sha256,
   'EXACT_THEME_CSS_DIGEST_PAIR_NOT_APPROVED');
  const plan=await super.prepare(subject,site,rel,operation,data,expected);
  return {...plan,backup_verified:true,website_changed:false};
 }
 async load(subject,args){
  const x=await super.load(subject,args);
  need(x.plan.operation==='replace'&&x.plan.before?.sha256===this.approval.before_sha256&&
   x.plan.after?.sha256===this.approval.after_sha256,'EXACT_THEME_CSS_DIGEST_PAIR_NOT_APPROVED');
  this.exactUtf8(x.old);this.exactUtf8(x.next);
  return x;
 }
}
