import {test} from 'node:test';
import assert from 'node:assert/strict';
import {verifyThemeSnapshot,THEME_TOOL} from '../src/staging-theme-archive.mjs';
import {handler} from '../src/server.mjs';
const THEME_SITE='test.example.net', slug='example-theme', THEME_PATH='wp-content/themes/'+slug;
const opts={site:THEME_SITE,slug};
const root='/host/staging', theme=root+'/'+THEME_PATH;
const stub=(change)=>{
 const data=new Map();
 for(const d of [root,root+'/wp-content',root+'/wp-content/themes',theme,theme+'/assets',theme+'/empty'])data.set(d,{d:true});
 for(const [f,b] of [['style.css','/* Test */'],['functions.php','<?php // inert fixture'],['assets/octet.bin',Buffer.from([0,255,6,0])]])data.set(theme+'/'+f,{b:Buffer.from(b)});
 change?.(data);
 const stat=p=>{const d=data.get(p);if(!d)throw Error('missing');
  return {isDirectory:()=>Boolean(d.d),isFile:()=>Boolean(d.b),uid:10,gid:11,mode:d.d?0o40755:0o100644,mtime:123,size:d.b?.length??0};};
 const children=p=>[...data.keys()].filter(k=>k.startsWith(p+'/')&&!k.slice(p.length+1).includes('/')).map(k=>({filename:k.slice(p.length+1)}));
 const api={lstat:stat,fstat:stat,realpath:p=>p,readdir:children,open:(p,flags)=>{assert.equal(flags,'r');return p;},close:()=>undefined,read:(p,buf,offset,len,start)=>data.get(p).b.copy(buf,offset,start,start+len)};
 return Object.fromEntries(Object.entries(api).map(([k,fn])=>[k,(...a)=>{const cb=a.pop();try{cb(null,fn(...a));}catch(e){cb(e);}}]));
};
test('fixed staging snapshot: private ZIP and separate extracted bytes, including binary and empty folders',async()=>{
 const result=await verifyThemeSnapshot(stub(),root,opts);
 assert.equal(result.status,'PRIVATE_THEME_ARCHIVE_COMPARED');
 assert.equal(result.site,THEME_SITE);assert.equal(result.files,3);assert.equal(result.directories,3);
 assert.match(result.archive_sha256,/^[a-f0-9]{64}$/);
 assert.equal(result.website_changed,false);assert.equal(result.restore_tested,false);assert.equal(result.download_available,false);
});
test('source rejects non-regular types, ambiguous names, missing theme entry and aborts',async()=>{
 await assert.rejects(verifyThemeSnapshot(stub(d=>d.set(theme+'/escape',{})),root,opts),/THEME_UNSAFE_ENTRY/);
 await assert.rejects(verifyThemeSnapshot(stub(d=>d.set(theme+'/STYLE.css',{b:Buffer.alloc(1)})),root,opts),/THEME_DUPLICATE_ENTRY/);
 await assert.rejects(verifyThemeSnapshot(stub(d=>d.delete(theme+'/style.css')),root,opts),/THEME_WRONG_SOURCE/);
 await assert.rejects(verifyThemeSnapshot(stub(),root,{...opts,signal:AbortSignal.abort()}),{name:'AbortError'});
});
test('MCP handler defaults off and allows only fixed staging with existing OAuth read scope',async()=>{
 const actor={subject:'test-owner',scopes:new Set(['hosting:read'])};
 const args={site:THEME_SITE};let count=0;
 const sftp={async verifyStagingThemeArchive(site){assert.equal(site,THEME_SITE);count++;return 'ok';}};
 await assert.rejects(handler({sftp})(THEME_TOOL,args,actor),/THEME_ARCHIVE_NOT_AUTHORIZED/);
 const live=handler({sftp,themeArchiveScope:{site:THEME_SITE},themeArchiveOwner:'test-owner'});
 await assert.rejects(live(THEME_TOOL,{site:'example.net'},actor),/THEME_ARCHIVE_NOT_AUTHORIZED/);
 await assert.rejects(live(THEME_TOOL,args,{scopes:new Set()}),/INSUFFICIENT_SCOPE/);
 await assert.rejects(live(THEME_TOOL,args,{...actor,subject:'another-owner'}),/THEME_ARCHIVE_NOT_AUTHORIZED/);
 assert.equal(await live(THEME_TOOL,args,actor),'ok');assert.equal(count,1);
});
