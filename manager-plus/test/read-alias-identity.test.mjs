import test from 'node:test';
import assert from 'node:assert/strict';
import {HostingerProvider,ActiveReadProvider} from '../src/provider.mjs';
import {handler} from '../src/server.mjs';
import {ScopedStorage} from '../src/core.mjs';
const parent='example.test',site='test.example.test',root='/home/fixture/domains/example.test/public_html';
const read={subject:'fixture-owner',scopes:new Set(['hosting:read'])};
const rejected={code:'SITE_NOT_FOUND_OR_AMBIGUOUS'};
function fixture(){
 const record=(domain,root_directory,extra={})=>({domain,root_directory,username:'fixture',order_id:101,is_enabled:true,website_type:'wordpress',...extra});
 const records=[record(parent,root),record(site,root+'/test')];
 const orders=[{id:101,status:'active'},{id:102,status:'active'}];
 const aliases=[{domain:site,root_directory:root+'/test'}],calls=[];
 const opts={token:'synthetic-only-token',orders:[101],request:async(url,options)=>{
  const u=new URL(url);assert.equal(u.hostname,'developers.hostinger.com');assert.equal(options.method,'GET');
  calls.push({path:u.pathname,query:Object.fromEntries(u.searchParams)});
  const route=u.pathname.split('/').at(-1);
  if(route==='orders'||route==='websites'){
   let data=route==='orders'?orders:records;
   if(u.searchParams.has('order_id'))data=data.filter(x=>x.order_id===Number(u.searchParams.get('order_id')));
   return {data,meta:{current_page:1,total:data.length}};
  }
  if(route==='subdomains')return {data:aliases};
  if(route==='files'){
   assert.ok(u.pathname.endsWith('/accounts/fixture/domains/example.test/files'));
   assert.equal(u.searchParams.get('directory'),'test');
   return {path:'test',offset:0,total_items:1,items:[{name:'license.txt',path:'license.txt',type:'file',size_bytes:7}]};
  }
  if(route==='content'){
   assert.ok(u.pathname.endsWith('/accounts/fixture/domains/example.test/files/content'));
   assert.equal(u.searchParams.get('path'),'test/license.txt');
   return {path:'test/license.txt',from_line:0,total_lines:1,size_bytes:7,content:'fixture'};
  }
  throw Error('Unexpected fixture endpoint');
 }};
 const provider=new ActiveReadProvider(opts),configured=new HostingerProvider(opts);
 const storage=new ScopedStorage({provider:configured,policies:new Map(),enabled:false});
 return {provider,configured,records,aliases,calls,invoke:handler({provider,storage,policies:new Map()})};
}
test('same exact website and corroborating child mapping resolve to one isolated read target',async()=>{
 const f=fixture(),r=await f.provider.resolve(site);
 assert.equal(r.domain,site);assert.equal(r.parent,parent);assert.equal(r.root,root+'/test');
 assert.equal(r.parentRoot,root);assert.equal(r.relativeRoot,'test');assert.equal(r.account,'fixture');assert.equal(r.order,101);
 assert.equal((await f.provider.resolve(parent)).relativeRoot,'');
 const check=await f.invoke('resolve_site',{site},read);
 assert.equal(check.site,site);assert.equal(check.parent,parent);assert.equal(check.file_write_configured,false);
 const listed=await f.invoke('list_files',{site,directory:''},read);
 assert.equal(listed.total,1);assert.equal(listed.items[0].name,'license.txt');
 const preview=await f.invoke('read_preview',{site,path:'license.txt'},read);
 assert.equal(preview.content,'fixture');assert.equal(preview.preview_only,true);
 // The write-scope resolver keeps the original ambiguity rule.
 await assert.rejects(f.configured.resolve(site),rejected);
 await assert.rejects(f.provider.call('/anything',{},'DELETE'),{code:'READ_ONLY_PROVIDER'});
});
test('different roots, accounts, orders and repeated child records remain blocked',async()=>{
 const a=fixture();a.records[1].root_directory=root+'/different';
 await assert.rejects(a.provider.resolve(site),rejected);
 const b=fixture();b.records[1].username='different';
 await assert.rejects(b.provider.resolve(site),rejected);
 const c=fixture();c.records[1].order_id=102;
 await assert.rejects(c.provider.resolve(site),rejected);
 const d=fixture();d.aliases.push({...d.aliases[0]});
 await assert.rejects(d.provider.resolve(site),{code:'AMBIGUOUS_SUBDOMAIN'});
});
test('disabled or inventory-only exact site cannot regain file access through child alias',async()=>{
 const a=fixture();a.records[1].is_enabled=false;
 await assert.rejects(a.provider.resolve(site),rejected);
 const b=fixture();b.records[1].username=null;b.records[1].root_directory=null;
 await assert.rejects(b.provider.resolve(site),rejected);
});
test('unchanged direct-only and subdomain-only reads and rejection of unknown targets',async()=>{
 const a=fixture();a.aliases.length=0;
 assert.equal((await a.provider.resolve(site)).parent,site);
 const b=fixture();b.records.pop();
 assert.equal((await b.provider.resolve(site)).parent,parent);
 await assert.rejects(b.provider.resolve('absent.example.test'),rejected);
});
