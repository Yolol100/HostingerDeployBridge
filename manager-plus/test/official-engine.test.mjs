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


const summaryNames = ['wordpress_installations_list','wordpress_installations_show-core-version','wordpress_plugins_list-installed','wordpress_themes_list-installed'];
const summaryCatalog = [...operations,...summaryNames.map(name => ({name, topic:'wordpress', annotations:{readOnlyHint:true,destructiveHint:false}}))];
const target = 'fixture.example.com';
const targetRow = {order_id:1,domain:target,website_type:'wordpress',is_enabled:true,username:'test_account'};
const installed = {domain:target,username:'test_account',id:'fixture-wp-1',is_valid:true,login:'private-login',email:'private@example.com'};
const wrapped = data => ({content:[{type:'text',text:JSON.stringify(data)}]});
const makeSummary = ({alter,orders=[1]}={}) => {
  const calls=[];
  const invoke=async(method,{operation,params})=>{
    calls.push({method,operation,params});
    if(alter){const changed=alter(operation,params);if(changed!==undefined)return wrapped(changed)}
    if(operation==='hosting_websites_list') return reply(params.order_id===1?[targetRow]:[],params.page,params.order_id===1?1:0);
    if(operation==='wordpress_installations_list')return wrapped([installed]);
    if(operation==='wordpress_installations_show-core-version')return wrapped({version:'6.9.0',vulnerabilities:[{private:'not forwarded'}],token:'secret'});
    if(summaryNames.includes(operation))return wrapped([{name:'fixture-package',title:'Fixture',version:'1.0.0',status:'active',update:null,vulnerabilities:[],secret:'not forwarded'}]);
    assert.fail('unknown operation');
  };
  return {calls,call:createOfficialReadBridge({operations:summaryCatalog,searchOperations,invoke,orders})};
};
test('enables only reviewed summary operations and resolves internal site and installation identifiers',async()=>{
  const {call,calls}=makeSummary();
  const audit=await call('official_catalog_audit',{},actor);
  assert.equal(audit.enabled_execute.length,5);
  const r=await call('official_wordpress_site_summary',{site:target},actor);
  assert.equal(r.site,target);
  assert.deepEqual(r.core,{version:'6.9.0',reported_vulnerabilities:1});
  assert.equal(r.plugins.length,1);assert.equal(r.themes.length,1);
  assert.ok(!JSON.stringify(r).includes('private-login')&&!JSON.stringify(r).includes('test_account')&&!JSON.stringify(r).includes('secret')&&!JSON.stringify(r).includes('not forwarded'));
  assert.deepEqual(calls[1].params,{username:'test_account',domain:target});
  assert.ok(calls.slice(2).every(x=>x.params.username==='test_account'&&x.params.software==='fixture-wp-1'));
});
test('blocks caller-supplied identities and unknown or ambiguous installations',async()=>{
  const {call,calls}=makeSummary();
  await assert.rejects(call('official_wordpress_site_summary',{site:target,username:'other'},actor),/INVALID_ARGUMENTS/);
  assert.equal(calls.length,0);
  await assert.rejects(call('official_wordpress_site_summary',{site:'another.example.com'},actor),/SITE_NOT_FOUND_OR_AMBIGUOUS/);
  for(const replacement of [[{...installed,username:'other'}],[{...installed,domain:'other.example.com'}],[{...installed,is_valid:false}],[installed,installed],[]]){
    const fake=makeSummary({alter:op=>op==='wordpress_installations_list'?replacement:undefined});
    await assert.rejects(fake.call('official_wordpress_site_summary',{site:target},actor),/INSTALLATION_(SCOPE_MISMATCH|NOT_FOUND_OR_AMBIGUOUS)/);
    assert.equal(fake.calls.length,2);
  }
});
test('summary requires reviewed read-only metadata and refuses generic provider execution',async()=>{
  const call=bridge(()=>assert.fail('provider called'));
  await assert.rejects(call('official_wordpress_site_summary',{site:target},actor),/SUMMARY_POLICY_NOT_AVAILABLE/);
  const unsafe=summaryCatalog.map(o=>o.name===summaryNames[0]?{...o,annotations:{readOnlyHint:false,destructiveHint:true}}:o);
  const gated=createOfficialReadBridge({operations:unsafe,searchOperations,invoke:()=>assert.fail('provider called'),orders:[1]});
  await assert.rejects(gated('official_wordpress_site_summary',{site:target},actor),/SUMMARY_POLICY_NOT_AVAILABLE/);
});
test('rejects unexpected provider data and target collision across orders',async()=>{
  const bad=makeSummary({alter:op=>op==='wordpress_plugins_list-installed'?[{name:'x',title:'x',version:'1',status:'active',vulnerabilities:{}}]:undefined});
  await assert.rejects(bad.call('official_wordpress_site_summary',{site:target},actor),/INVALID_UPSTREAM_VULNERABILITIES/);
  const collision=createOfficialReadBridge({operations:summaryCatalog,searchOperations,orders:[1,2],invoke:async(_, {params})=>reply([{...targetRow,order_id:params.order_id}],1,1)});
  await assert.rejects(collision('official_wordpress_site_summary',{site:target},actor),/SITE_NOT_FOUND_OR_AMBIGUOUS/);
});

test('diagnostic resolves a broken installation without enabling the ordinary summary or arbitrary software IDs',async()=>{
 const diagnostic={name:'wordpress_installations_check-if-are-valid',annotations:{readOnlyHint:true,destructiveHint:false},inputSchema:{type:'object',properties:{username:{type:'string'},software_ids:{type:'array'},force:{type:'boolean'}},required:['username','software_ids']}};
 const calls=[];
 const call=createOfficialReadBridge({operations:[...summaryCatalog,diagnostic],searchOperations,orders:[1],invoke:async(_,{operation,params})=>{
  calls.push({operation,params});
  if(operation==='hosting_websites_list')return reply([targetRow],1,1);
  if(operation==='wordpress_installations_list')return wrapped([{...installed,is_valid:false}]);
  if(operation===diagnostic.name)return wrapped([{software_id:installed.id,is_valid:false}]);
  assert.fail('Unexpected provider operation');
 }});
 const result=await call('official_site_read',{site:target,action:'wordpress_installation_validity'},actor);
 assert.equal(result.data.is_valid,false);assert.deepEqual(calls.at(-1).params,{username:installed.username,software_ids:[installed.id],force:false});
 await assert.rejects(call('official_wordpress_site_summary',{site:target},actor),/INSTALLATION_SCOPE_MISMATCH/);
 await assert.rejects(call('official_site_read',{site:target,action:'wordpress_installation_validity',software_ids:['other']},actor),/INVALID_ARGUMENTS/);
});
