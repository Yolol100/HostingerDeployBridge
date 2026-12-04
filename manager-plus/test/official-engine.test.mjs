import test from 'node:test';
import assert from 'node:assert/strict';
import { catalogReceipt, createOfficialReadBridge } from '../src/official-engine.mjs';
const operations = [
  { name: 'hosting_websites_list', topic: 'hosting', annotations: { readOnlyHint: true, destructiveHint: false } },
  { name: 'hosting_websites_delete', topic: 'hosting', annotations: { destructiveHint: true } },
  { name: 'hidden', hidden: true, topic: 'hosting' }
];
const actor = { scopes: new Set(['hosting:read']) };
const row = (id, i, type = 'wordpress') => ({ order_id: id, domain: `site-${id}-${i}.example.com`, website_type: type, is_enabled: true, username: 'private', root_directory: '/private' });
const reply = (rows, page, total) => ({ content: [{ type: 'text', text: JSON.stringify({ data: rows, meta: { total, current_page: page } }) }] });
const searchOperations = () => [{ operation: 'hosting_websites_delete', destructive: true }];
const bridge = (invoke, orders = [1]) => createOfficialReadBridge({ operations, searchOperations, invoke, orders });

test('reports visible, hidden and remaining operations without claiming parity', () => {
  const r = catalogReceipt(operations);
  assert.equal(r.total,3); assert.equal(r.visible,2); assert.equal(r.hidden,1); assert.equal(r.remaining_visible,1); assert.equal(r.production_writes_enabled,false);
});
test('requires pinned inventory metadata and rejects duplicate operations', () => {
  assert.throws(() => catalogReceipt([operations[1]]), /UPSTREAM_INVENTORY_CHANGED/);
  assert.throws(() => catalogReceipt([...operations, operations[0]]), /INVALID_UPSTREAM_CATALOG/);
});
test('search reports unsupported write without invoking it', async () => {
  const r = await bridge(() => assert.fail('provider called'))('official_search',{query:'delete'},actor);
  assert.equal(r.operations[0].enabled_in_manager_plus,false);
});
test('rejects unknown and mutating tools before any provider request', async () => {
  const call = bridge(() => assert.fail('provider called'));
  await assert.rejects(call('execute',{operation:'hosting_websites_delete'},actor), /UNKNOWN_OR_DISABLED_TOOL/);
  await assert.rejects(call('official_wordpress_inventory',{order_id:2},actor), /INVALID_ARGUMENTS/);
  await assert.rejects(call('official_catalog_audit',{},{}), /INSUFFICIENT_SCOPE/);
});
test('collects more than 100 sites across pages and orders with no private metadata', async () => {
  const requests=[];
  const call=bridge(async (method,{operation,params})=>{
    requests.push([method,operation,params]);
    const total=params.order_id===1?121:2;
    const start=(params.page-1)*100;
    return reply(Array.from({length:Math.min(100,total-start)},(_,i)=>row(params.order_id,start+i)),params.page,total);
  },[1,2]);
  const r=await call('official_wordpress_inventory',{},actor);
  assert.equal(r.total,123); assert.equal(requests.length,3); assert.deepEqual(Object.keys(r.websites[0]),['site','enabled']);
  assert.ok(requests.every(([m,o,p])=>m==='execute'&&o==='hosting_websites_list'&&p.website_types[0]==='wordpress'));
});
test('rejects cross-order and non-WordPress rows', async () => {
  await assert.rejects(bridge(async()=>reply([row(2,1)],1,1))('official_wordpress_inventory',{},actor),/INVENTORY_SCOPE_MISMATCH/);
  await assert.rejects(bridge(async()=>reply([row(1,1,'nodejs')],1,1))('official_wordpress_inventory',{},actor),/INVENTORY_SCOPE_MISMATCH/);
});
test('rejects inconsistent pagination, duplicate sites and incomplete lists', async () => {
  await assert.rejects(bridge(async()=>reply([],1,1))('official_wordpress_inventory',{},actor),/INCOMPLETE_INVENTORY/);
  await assert.rejects(bridge(async()=>reply([row(1,1),row(1,1)],1,2))('official_wordpress_inventory',{},actor),/INVENTORY_SCOPE_MISMATCH/);
  await assert.rejects(bridge(async(_, {params})=>reply([row(1,params.page)],params.page,params.page===1?2:3))('official_wordpress_inventory',{},actor),/INVENTORY_CHANGED/);
});
test('does not treat upstream errors as successful inventory', async () => {
  await assert.rejects(bridge(async()=>({isError:true,content:[]}))('official_wordpress_inventory',{},actor),/UPSTREAM_OPERATION_FAILED/);
  await assert.rejects(bridge(async()=>({content:[{type:'text',text:'invalid'}]}))('official_wordpress_inventory',{},actor),/INVALID_UPSTREAM_RESPONSE/);
});
