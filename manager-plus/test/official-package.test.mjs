import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {catalogReceipt,createOfficialReadBridge,OFFICIAL_VERSION} from '../src/official-engine.mjs';
const require=createRequire(import.meta.url);
const packagePath=require.resolve('@hostinger/mcp/package.json');
const pkg=JSON.parse(readFileSync(packagePath,'utf8'));
const root=dirname(packagePath);
const {default:operations}=await import(pathToFileURL(join(root,'src/core/tools/all.js')).href);
const {searchOperations}=await import(pathToFileURL(join(root,'src/core/catalog.js')).href);
const actor={scopes:new Set(['hosting:read'])};
const call=createOfficialReadBridge({operations,searchOperations,orders:[101],invoke:()=>assert.fail('metadata tests must not invoke provider')});
test('actual pinned upstream package supplies complete visible catalog',async()=>{
  assert.equal(pkg.name,'@hostinger/mcp');assert.equal(pkg.version,OFFICIAL_VERSION);
  const receipt=catalogReceipt(operations);
  assert.equal(receipt.total,469);assert.equal(receipt.visible,424);
  assert.equal(receipt.hidden,45);assert.equal(receipt.enabled_execute.length,32);
  assert.equal(receipt.remaining_visible,392);assert.equal(receipt.production_writes_enabled,false);
  assert.equal(receipt.reviewed_read_count,32);assert.equal(receipt.reviewed_write_count,9);
  assert.equal(receipt.remaining_without_candidate_policy,383);
  const found=await call('official_search',{query:'list websites',limit:10},actor);
  assert.ok(found.operations.some(op=>op.operation==='hosting_websites_list'&&op.enabled_in_manager_plus));
});
test('all visible operations have a reconciled stable coverage record and no live claim',async()=>{
  let offset=0;const all=[];
  do{
    const page=await call('official_catalog_coverage',{offset,limit:100},actor);
    all.push(...page.operations);offset=page.next_offset;
  }while(offset!==null);
  assert.equal(all.length,424);assert.equal(new Set(all.map(op=>op.operation)).size,424);
  assert.equal(all.filter(op=>op.candidate_status==='CANDIDATE_POLICY_AVAILABLE').length,32);
  assert.equal(all.filter(op=>op.candidate_status==='CANDIDATE_WRITE_POLICY_NOT_EXPOSED').length,9);
  assert.equal(all.filter(op=>op.candidate_status==='POLICY_NOT_IMPLEMENTED').length,383);
  const write=all.find(op=>op.operation==='wordpress_maintenance_toggle');
  assert.equal(write.execution_mode,'approved_change');assert.equal(write.site_write_action,'maintenance');
  assert.equal(write.requires_site_and_owner_approval,true);assert.equal(write.enabled_in_manager_plus,false);
  assert.ok(all.every(op=>op.live_execution_verified===false));
  assert.deepEqual(all.map(op=>op.operation),operations.filter(op=>!op.hidden&&!op.internal).map(op=>op.name).sort());
  await assert.rejects(call('official_catalog_coverage',{offset:425},actor),/INVALID_COVERAGE_PAGE/);
});

test('historical DNS detail policy is disabled if its exact-site list dependency changes',()=>{
  const changed=operations.map(op=>op.name==='dns_snapshots_list'?{...op,annotations:{...op.annotations,readOnlyHint:false}}:op);
  const receipt=catalogReceipt(changed);
  assert.ok(!receipt.enabled_execute.includes('dns_snapshots_list'));
  assert.ok(!receipt.enabled_execute.includes('dns_snapshots_get'));
  assert.equal(receipt.reviewed_read_count,30);
});
