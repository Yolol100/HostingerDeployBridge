import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {withLocalStagingTheme} from '../src/local-staging-theme.mjs';
import {verifyThemeSnapshot} from '../src/staging-theme-archive.mjs';

const slug='test-theme';
async function fixture(t){
 const temp=await fs.mkdtemp(path.join(tmpdir(),'hmp-local-test-'));
 t.after(()=>fs.rm(temp,{recursive:true,force:true}));
 const root=await fs.realpath(temp),theme=path.join(root,'wp-content/themes',slug);
 await fs.mkdir(path.join(theme,'assets'),{recursive:true});
 await fs.writeFile(path.join(theme,'style.css'),'/* inert */');
 await fs.writeFile(path.join(theme,'functions.php'),'<?php // not executed');
 await fs.writeFile(path.join(theme,'assets/file.bin'),Buffer.from([1,0,255]));
 return {root,theme};
}
const call=(api,method,...args)=>new Promise((resolve,reject)=>api[method](...args,(err,v)=>err?reject(err):resolve(v)));
test('local snapshot, ZIP and isolated comparison preserve binary and staging source',async t=>{
 const {root,theme}=await fixture(t);
 const result=await withLocalStagingTheme(root,slug,r=>verifyThemeSnapshot(r,root,{site:'test.example.org',slug}));
 assert.equal(result.files,3);
 assert.equal(result.isolated_extraction_verified,true);
 assert.equal(result.website_changed,false);
 assert.deepEqual(await fs.readFile(path.join(theme,'assets/file.bin')),Buffer.from([1,0,255]));
});
test('local read adapter refuses siblings, writes, symlinks and hardlinks',async t=>{
 const {root,theme}=await fixture(t);
 const original=path.join(theme,'style.css');
 await fs.symlink(original,path.join(theme,'symbolic.css'));
 await fs.link(original,path.join(theme,'linked.css'));
 await withLocalStagingTheme(root,slug,async r=>{
  for(const name of ['symbolic.css','linked.css','style.css'])
   await assert.rejects(call(r,'open',path.join(theme,name),'r'),/THEME_LOCAL_UNSAFE_ENTRY/);
  await assert.rejects(call(r,'open',path.join(theme,'functions.php'),'w'),/THEME_LOCAL_READ_ONLY/);
  await assert.rejects(call(r,'lstat',root+'/wp-config.php'),/THEME_LOCAL_SCOPE/);
  await assert.rejects(call(r,'lstat',theme+'/../another/style.css'),/THEME_LOCAL_SCOPE/);
 });
});
test('a symlink cannot stand in for the configured root or theme folder',async t=>{
 const {root,theme}=await fixture(t);
 await fs.rename(theme,theme+'-real');
 await fs.symlink(theme+'-real',theme);
 await assert.rejects(withLocalStagingTheme(root,slug,r=>call(r,'readdir',theme)),/THEME_LOCAL_UNSAFE_ENTRY/);
 await fs.symlink(root,root+'/root-link');
 await assert.rejects(withLocalStagingTheme(root+'/root-link',slug,()=>{}));
});
