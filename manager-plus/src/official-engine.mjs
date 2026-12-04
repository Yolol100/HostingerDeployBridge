import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { GateError, DOMAIN, relative } from './security.mjs';
import { providerRoot } from './provider.mjs';
import { reviewedSitePolicies, invokeReviewedSiteRead } from './official-site-reads.mjs';
import { reviewedOfficialWrites,createOfficialSiteChangeGate } from './official-site-writes.mjs';

// Optional first integration batch. The official CLI performs every API call.
// Never pass an incoming ChatGPT token to Hostinger or enable generic writes.
export const OFFICIAL_VERSION = '6.10.0';
const INVENTORY = 'hosting_websites_list';
const INSTALLATIONS = 'wordpress_installations_list';
const CORE_VERSION = 'wordpress_installations_show-core-version';
const PLUGINS = 'wordpress_plugins_list-installed';
const THEMES = 'wordpress_themes_list-installed';
const SUMMARY_OPS = [INSTALLATIONS, CORE_VERSION, PLUGINS, THEMES];
const idString = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const readMetadata = op => !op.hidden && !op.internal && op.annotations?.readOnlyHint === true && op.annotations?.destructiveHint === false;
const PAGE_SIZE = 100;
const MAX_PAGES = 100;
const fail = code => { throw new GateError(code); };
const check = (condition, code) => { if (!condition) fail(code); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const safeDomain = value => typeof value === 'string' && DOMAIN.test(value);
const scopes = actor => check(actor?.scopes?.has('hosting:read'), 'INSUFFICIENT_SCOPE');
const plainArgs = (args, keys) => check(object(args) && Object.keys(args).every(key => keys.includes(key)), 'INVALID_ARGUMENTS');

export function catalogReceipt(operations) {
  check(Array.isArray(operations) && operations.length > 0, 'INVALID_UPSTREAM_CATALOG');
  const seen = new Set(), groups = Object.create(null);
  let visible = 0, hidden = 0;
  for (const op of operations) {
    check(object(op) && typeof op.name === 'string' && !seen.has(op.name), 'INVALID_UPSTREAM_CATALOG');
    seen.add(op.name);
    if (op.hidden || op.internal) { hidden++; continue; }
    visible++;
    const group = op.topic ?? op.group ?? 'unknown';
    groups[group] = (groups[group] ?? 0) + 1;
  }
  const inventory = operations.find(op => op.name === INVENTORY && !op.hidden && !op.internal && op.annotations?.readOnlyHint === true && op.annotations?.destructiveHint === false);
  check(inventory, 'UPSTREAM_INVENTORY_CHANGED');
  const summaryAvailable = SUMMARY_OPS.every(name => operations.some(op => op.name === name && readMetadata(op)));
  const reviewedBase = reviewedSitePolicies(operations).filter(([,policy]) => !['installation','installation_validity'].includes(policy.scope) || summaryAvailable);
  const reviewed = reviewedBase.filter(([,policy])=>!policy.dependsOn||reviewedBase.some(([,dependency])=>dependency.name===policy.dependsOn));
  const enabled = [INVENTORY, ...(summaryAvailable ? SUMMARY_OPS : []), ...reviewed.map(([,policy])=>policy.name)];
  const reviewed_site_actions = Object.fromEntries(reviewed.map(([action,policy])=>[action,{operation:policy.name,coverage:policy.summary?'summary_only':'projected_read'}]));
  const reviewed_write_actions=Object.fromEntries(reviewedOfficialWrites(operations).filter(([,p])=>summaryAvailable&&enabled.includes(p.read)).map(([action,p])=>[action,{operation:p.write,asynchronous:p.async===true,cache_ack_only:p.ackOnly===true}]));
  const writes=Object.values(reviewed_write_actions).map(p=>p.operation);
  const covered=new Set([...enabled,...writes]);
  check(covered.size===enabled.length+writes.length,'DUPLICATE_CANDIDATE_POLICY');
  return { version: OFFICIAL_VERSION, total: seen.size, visible, hidden, groups, enabled_execute: enabled, reviewed_site_actions, reviewed_write_actions, reviewed_read_count:enabled.length, reviewed_write_count:writes.length, remaining_visible: visible - enabled.length, remaining_without_candidate_policy:visible-covered.size, production_writes_enabled: false };
}

function parseResult(response) {
  check(object(response) && response.isError !== true, 'UPSTREAM_OPERATION_FAILED');
  if (object(response.structuredContent) || Array.isArray(response.structuredContent)) return response.structuredContent;
  const parts = response.content;
  check(Array.isArray(parts) && parts.length === 1 && parts[0]?.type === 'text' && typeof parts[0].text === 'string', 'INVALID_UPSTREAM_RESPONSE');
  check(Buffer.byteLength(parts[0].text) <= 8 * 1024 * 1024, 'UPSTREAM_RESPONSE_TOO_LARGE');
  try { return JSON.parse(parts[0].text); } catch { fail('INVALID_UPSTREAM_RESPONSE'); }
}

export function createOfficialReadBridge({ operations, searchOperations, invoke, orders, writeOptions }) {
  const receipt = catalogReceipt(operations);
  check(typeof searchOperations === 'function' && typeof invoke === 'function', 'INVALID_UPSTREAM_ADAPTER');
  check(Array.isArray(orders) && orders.length > 0 && orders.length <= 100 && orders.every(id => Number.isSafeInteger(id) && id > 0) && new Set(orders).size === orders.length, 'INVALID_ORDER_SCOPE');
  const approved = [...orders];
  const summaryAvailable = SUMMARY_OPS.every(op => receipt.enabled_execute.includes(op));
  const run = async (operation, params) => {
    check(receipt.enabled_execute.includes(operation)||(writeOptions&&Object.values(receipt.reviewed_write_actions).some(p=>p.operation===operation)), 'UNKNOWN_OR_DISABLED_OPERATION');
    return parseResult(await invoke('execute', { operation, params }));
  };
  async function exactSite(site, parentOf=null) {
    check(safeDomain(site), 'INVALID_SITE');
    const matches = [];
    check(parentOf===null||approved.includes(parentOf.order),'PARENT_SCOPE_MISMATCH');
    for (const order of parentOf===null?approved:[parentOf.order]) {
      let total = null, seen = 0, complete = false;
      for (let page = 1; page <= MAX_PAGES; page++) {
        const data = await run(INVENTORY, { order_id: order, ...(parentOf===null?{website_types:['wordpress']}:{ }), domain: site, page, per_page: PAGE_SIZE });
        check(object(data) && Array.isArray(data.data) && data.data.length <= PAGE_SIZE && Number.isSafeInteger(data.meta?.total) && data.meta.total >= 0 && data.meta.current_page === page, 'INVALID_UPSTREAM_INVENTORY');
        if (total === null) total = data.meta.total;
        check(total === data.meta.total, 'INVENTORY_CHANGED');
        for (const row of data.data) {
          check(object(row) && row.order_id === order && (parentOf!==null||row.website_type === 'wordpress') && safeDomain(row.domain) && typeof row.is_enabled === 'boolean', 'INVENTORY_SCOPE_MISMATCH');
          if (row.domain === site) {
            check(row.is_enabled && idString(row.username), 'SITE_NOT_ENABLED_OR_ACCOUNT_UNVERIFIED');
            check(parentOf===null||row.username===parentOf.username,'PARENT_SCOPE_MISMATCH');
            check(row.parent_domain==null||row.parent_domain===''||safeDomain(row.parent_domain),'INVALID_PARENT_DOMAIN');
            matches.push({ site, username: row.username, order: row.order_id, parent: row.parent_domain||null, root: row.root_directory??null });
          }
        }
        seen += data.data.length;
        check(seen <= total, 'INVALID_UPSTREAM_INVENTORY');
        if (seen === total) { complete = true; break; }
        check(data.data.length > 0, 'INCOMPLETE_INVENTORY');
      }
      check(complete, 'INCOMPLETE_INVENTORY');
    }
    check(matches.length === 1, 'SITE_NOT_FOUND_OR_AMBIGUOUS');
    return matches[0];
  }
  // Upstream domain-only custom operations use a global findWebsite
  // lookup. Verify that lookup cannot select another account's same domain.
  async function assertUnambiguousProviderDomain(target){
    let total=null,seen=0,matches=0,complete=false;
    for(let page=1;page<=MAX_PAGES;page++){
      const data=await run(INVENTORY,{domain:target.site,page,per_page:PAGE_SIZE});
      check(object(data)&&Array.isArray(data.data)&&data.data.length<=PAGE_SIZE&&Number.isSafeInteger(data.meta?.total)&&data.meta.total>=0&&data.meta.current_page===page,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
      if(total===null)total=data.meta.total;
      check(total===data.meta.total,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
      for(const row of data.data){
        check(object(row)&&typeof row.domain==='string'&&safeDomain(row.domain.toLowerCase()),'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
        if(row.domain.toLowerCase()!==target.site.toLowerCase())continue;
        matches++;
        check(row.domain===target.site&&row.order_id===target.order&&row.username===target.username&&row.website_type==='wordpress'&&row.is_enabled===true&&(row.parent_domain||null)===target.parent&&(row.root_directory??null)===target.root,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
      }
      seen+=data.data.length;check(seen<=total,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
      if(seen===total){complete=true;break;}
      check(data.data.length>0,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
    }
    check(complete&&matches===1,'OFFICIAL_DOMAIN_RESOLUTION_UNVERIFIED');
  }
  async function exactFileTarget(target) {
    const root=providerRoot(target.root);
    let parentSite=target.site,prefix='';
    if(target.parent!==null){
      check(target.site.endsWith('.'+target.parent)&&target.site!==target.parent,'PARENT_SCOPE_MISMATCH');
      const parent=await exactSite(target.parent,target);
      const parentRoot=providerRoot(parent.root);
      check(parent.parent===null&&parent.order===target.order&&parent.username===target.username&&root.startsWith(parentRoot+'/'),'PARENT_SCOPE_MISMATCH');
      prefix=relative(root.slice(parentRoot.length+1));parentSite=parent.site;
    }
    // A primary site's web root can contain another registered site. Resolve
    // the complete current order, without a WordPress filter, before listing
    // files so a different installation cannot be reached through its parent.
    const seen=new Set(),excludedRoots=[];
    let total=null,matched=0,complete=false;
    for(let page=1;page<=MAX_PAGES;page++){
      const data=await run(INVENTORY,{order_id:target.order,page,per_page:PAGE_SIZE});
      check(object(data)&&Array.isArray(data.data)&&data.data.length<=PAGE_SIZE&&Number.isSafeInteger(data.meta?.total)&&data.meta.total>=0&&data.meta.current_page===page,'INCOMPLETE_FILE_ROOT_INVENTORY');
      if(total===null)total=data.meta.total;
      check(total===data.meta.total,'INVENTORY_CHANGED');
      for(const row of data.data){
        check(object(row)&&row.order_id===target.order&&safeDomain(row.domain)&&typeof row.is_enabled==='boolean'&&!seen.has(row.domain),'INCOMPLETE_FILE_ROOT_INVENTORY');
        seen.add(row.domain);
        // Disabled registered sites may retain their files. They are still isolated.
        // The provider lists its managed AI Builder (formerly Horizons)
        // products alongside web hosting. A record with all three mapping
        // fields explicitly null has no accessible website file root.
        // Never skip an unknown product or a partially mapped record.
        if(row.website_type==='horizons'&&row.username===null&&row.root_directory===null&&row.parent_domain===null)continue;
        check(idString(row.username),'INCOMPLETE_FILE_ROOT_INVENTORY');
        if(row.username!==target.username)continue;
        const otherRoot=providerRoot(row.root_directory);
        if(row.domain===target.site){
          check(otherRoot===root&&row.website_type==='wordpress'&&(row.parent_domain||null)===target.parent,'FILE_ROOT_INVENTORY_CHANGED');
          matched++;continue;
        }
        check(otherRoot!==root,'AMBIGUOUS_FILE_ROOT');
        if(root.startsWith(otherRoot+'/'))check(row.domain===parentSite&&target.parent!==null&&prefix===root.slice(otherRoot.length+1),'UNEXPECTED_FILE_ROOT_ANCESTOR');
        else if(otherRoot.startsWith(root+'/'))excludedRoots.push(relative(otherRoot.slice(root.length+1)));
      }
      check(seen.size<=total,'INCOMPLETE_FILE_ROOT_INVENTORY');
      if(seen.size===total){complete=true;break;}
      check(data.data.length>0,'INCOMPLETE_FILE_ROOT_INVENTORY');
    }
    check(complete&&matched===1,'INCOMPLETE_FILE_ROOT_INVENTORY');
    return {username:target.username,domain:parentSite,prefix,excludedRoots:[...new Set(excludedRoots)].sort()};
  }
  async function exactInstallation(target,{requireValid=true}={}) {
    const installs = await run(INSTALLATIONS, { username: target.username, domain: target.site });
    check(Array.isArray(installs) && installs.length === 1, 'INSTALLATION_NOT_FOUND_OR_AMBIGUOUS');
    const installation = installs[0];
    check(object(installation) && installation.domain === target.site && installation.username === target.username && (requireValid?installation.is_valid===true:typeof installation.is_valid==='boolean') && idString(installation.id), 'INSTALLATION_SCOPE_MISMATCH');
    return { username: target.username, software: installation.id };
  }
  const label = (value, max = 256) => {
    check(typeof value === 'string' && value.length > 0 && value.length <= max && !/[\x00-\x1f\x7f]/.test(value), 'INVALID_UPSTREAM_LABEL');
    return value;
  };
  const vulnerabilityCount = value => {
    check(value === undefined || value === null || Array.isArray(value) && value.length <= 10000, 'INVALID_UPSTREAM_VULNERABILITIES');
    return Array.isArray(value) ? value.length : null;
  };
  const packages = rows => {
    check(Array.isArray(rows) && rows.length <= 1000, 'INVALID_UPSTREAM_PACKAGES');
    return rows.map(row => {
      check(object(row), 'INVALID_UPSTREAM_PACKAGE');
      return { name: label(row.name), title: typeof row.title === 'string' && row.title.length ? label(row.title) : null, version: label(row.version, 128), status: label(row.status, 64), update_reported: row.update === undefined || row.update === null ? null : Boolean(row.update), reported_vulnerabilities: vulnerabilityCount(row.vulnerabilities) };
    });
  };
  const writeGate=writeOptions?createOfficialSiteChangeGate({operations,run,resolveSite:exactSite,resolveInstallation:exactInstallation,assertUnambiguousProviderDomain,authorizeApproval:writeOptions.authorizeApproval,authorizeSite:writeOptions.authorizeSite,now:writeOptions.now}):null;
  const readsByOperation=new Map(Object.entries(receipt.reviewed_site_actions).map(([action,p])=>[p.operation,{action,coverage:p.coverage}]));
  const writesByOperation=new Map(Object.entries(receipt.reviewed_write_actions).map(([action,p])=>[p.operation,action]));
  const canPrepareWrite=actor=>Boolean(writeGate)&&actor.scopes?.has('hosting:production')===true;
  function operationCoverage(operation,actor){
    const read=receipt.enabled_execute.includes(operation),siteRead=readsByOperation.get(operation),write=writesByOperation.get(operation);
    const writeReady=Boolean(write)&&canPrepareWrite(actor);
    return {
      enabled_in_manager_plus:read||writeReady,
      candidate_status:read?'CANDIDATE_POLICY_AVAILABLE':write?(writeReady?'CANDIDATE_WRITE_POLICY_AVAILABLE':'CANDIDATE_WRITE_POLICY_NOT_EXPOSED'):'POLICY_NOT_IMPLEMENTED',
      execution_mode:siteRead?.coverage??(read?'projected_read':write?'approved_change':null),
      execution:operation===INVENTORY?'official_wordpress_inventory':siteRead?'official_site_read':read?'official_wordpress_site_summary':write?(writeReady?'official_prepare_site_change':'OFFICIAL_WRITE_AUTHORIZATION_REQUIRED'):'POLICY_NOT_IMPLEMENTED',
      site_read_action:siteRead?.action??null,site_write_action:write??null,
      requires_site_and_owner_approval:Boolean(write),live_execution_verified:false
    };
  }
  return async function call(name, args, actor) {
    scopes(actor);
    if(['official_prepare_site_change','official_apply_site_change','official_inspect_site_change'].includes(name)){
      check(writeGate,'OFFICIAL_WRITES_NOT_CONFIGURED');return writeGate(name,args,actor);
    }
    if (name === 'official_catalog_audit') {
      plainArgs(args, []);
      return {...structuredClone(receipt),production_writes_enabled:Boolean(writeGate)};
    }
    if (name === 'official_catalog_coverage') {
      plainArgs(args, ['offset','limit']);
      const offset=args.offset??0,limit=args.limit??50;
      check(Number.isSafeInteger(offset)&&offset>=0&&offset<=receipt.visible&&Number.isSafeInteger(limit)&&limit>=1&&limit<=100,'INVALID_COVERAGE_PAGE');
      const rows=operations.filter(op=>!op.hidden&&!op.internal).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
      const page=rows.slice(offset,offset+limit).map(op=>({
        operation:op.name,group:op.topic??op.group??'unknown',read_only:readMetadata(op),
        destructive:op.annotations?.destructiveHint===true,
        ...operationCoverage(op.name,actor)
      }));
      return {version:OFFICIAL_VERSION,total:rows.length,offset,limit,next_offset:offset+page.length<rows.length?offset+page.length:null,operations:page};
    }
    if (name === 'official_search') {
      plainArgs(args, ['query','limit']);
      const limit = args.limit ?? 5;
      check(typeof args.query === 'string' && args.query.length <= 150 && /[a-z0-9]/i.test(args.query) && Number.isInteger(limit) && limit >= 1 && limit <= 20, 'INVALID_QUERY');
      const hits = searchOperations(operations, args.query, limit);
      check(Array.isArray(hits) && hits.length <= limit, 'INVALID_UPSTREAM_SEARCH');
      return { operations: hits.map(op => ({ ...op, ...operationCoverage(op.operation,actor) })) };
    }
    if (name === 'official_site_read') {
      plainArgs(args,['site','action','directory','offset','page','record_type','query','snapshot_id']);
      const {site,action,...options}=args;
      return invokeReviewedSiteRead({action,site,args:options,enabled:receipt.enabled_execute,resolveSite:async requested=>{
          const target=await exactSite(requested);
          if(['hosting_website_settings','hosting_website_domains'].includes(action))await assertUnambiguousProviderDomain(target);
          return target;
        },resolveInstallation:exactInstallation,resolveFileTarget:exactFileTarget,run});
    }
    if (name === 'official_wordpress_site_summary') {
      check(summaryAvailable, 'SUMMARY_POLICY_NOT_AVAILABLE');
      plainArgs(args, ['site']);
      const target = await exactSite(args.site);
      const params = await exactInstallation(target);
      const core = await run(CORE_VERSION, params);
      check(object(core), 'INVALID_UPSTREAM_CORE');
      const plugins = packages(await run(PLUGINS, params));
      const themes = packages(await run(THEMES, params));
      return { site: target.site, core: { version: label(core.version, 128), reported_vulnerabilities: vulnerabilityCount(core.vulnerabilities) }, plugins, themes, source: 'official_hostinger_mcp', write_access_verified: false };
    }
    check(name === 'official_wordpress_inventory', 'UNKNOWN_OR_DISABLED_TOOL');
    plainArgs(args, []);
    const all = new Map();
    for (const order of approved) {
      let total = null, seen = 0, complete = false;
      for (let page = 1; page <= MAX_PAGES; page++) {
        const data = parseResult(await invoke('execute', { operation: INVENTORY, params: { order_id: order, website_types: ['wordpress'], page, per_page: PAGE_SIZE } }));
        check(object(data) && Array.isArray(data.data) && data.data.length <= PAGE_SIZE && Number.isSafeInteger(data.meta?.total) && data.meta.total >= 0 && data.meta.current_page === page, 'INVALID_UPSTREAM_INVENTORY');
        if (total === null) total = data.meta.total;
        check(total === data.meta.total, 'INVENTORY_CHANGED');
        for (const row of data.data) {
          check(object(row) && row.order_id === order && row.website_type === 'wordpress' && safeDomain(row.domain) && typeof row.is_enabled === 'boolean' && !all.has(row.domain), 'INVENTORY_SCOPE_MISMATCH');
          all.set(row.domain, { site: row.domain, enabled: row.is_enabled });
        }
        seen += data.data.length;
        check(seen <= total, 'INVALID_UPSTREAM_INVENTORY');
        if (seen === total) { complete = true; break; }
        check(data.data.length > 0, 'INCOMPLETE_INVENTORY');
      }
      check(complete, 'INCOMPLETE_INVENTORY');
    }
    return { total: all.size, websites: [...all.values()].sort((a,b) => a.site.localeCompare(b.site)), source: 'official_hostinger_mcp', write_access_verified: false };
  };
}

const require = createRequire(import.meta.url);
let runtimePromise;
export async function loadOfficialRuntime(){
  check(Number(process.versions.node.split('.')[0]) >= 24, 'OFFICIAL_NODE_24_REQUIRED');
  if(!runtimePromise)runtimePromise=(async()=>{
    const packagePath=require.resolve('@hostinger/mcp/package.json');
    const pkg=JSON.parse(readFileSync(packagePath,'utf8'));
    check(pkg.name==='@hostinger/mcp'&&pkg.version===OFFICIAL_VERSION,'OFFICIAL_VERSION_MISMATCH');
    const root=dirname(packagePath),entry=join(root,'src/servers/all.js');
    const upstreamRequire=createRequire(packagePath);
    const load=file=>import(pathToFileURL(file).href);
    const [{default:operations},{searchOperations},{Client},{StdioClientTransport}]=await Promise.all([
      load(join(root,'src/core/tools/all.js')),
      load(join(root,'src/core/catalog.js')),
      load(upstreamRequire.resolve('@modelcontextprotocol/sdk/client/index.js')),
      load(upstreamRequire.resolve('@modelcontextprotocol/sdk/client/stdio.js'))
    ]);
    catalogReceipt(operations);
    return {operations,searchOperations,Client,StdioClientTransport,entry};
  })().catch(error=>{runtimePromise=undefined;throw error});
  return runtimePromise;
}

// One isolated process per execution session; metadata-only operations do not
// spawn a provider process. The test seam is code-level injection, never a
// caller parameter or environment setting that can redirect provider traffic.
export function createOfficialRuntimeBridge({runtime,orders,makeTransport,writeOptions}){
  check(typeof makeTransport==='function','INVALID_UPSTREAM_TRANSPORT');
  return async function call(tool,input,principal){
    scopes(principal);
    let transport,client,connected=false;
    let active=false;
    const invoke=async(method,params)=>{
      if(!connected){
        client=new runtime.Client({name:'hostinger-manager-plus',version:'0.3.2'});
        transport=makeTransport();
        await client.connect(transport,{timeout:15000});
        connected=true;
        const list=await client.listTools({}, {timeout:15000});
        check(Array.isArray(list.tools)&&list.tools.some(t=>t.name==='execute'),'UPSTREAM_EXECUTE_NOT_AVAILABLE');
      }
      active=true;
      try{return await client.callTool({name:method,arguments:params},undefined,{timeout:15000})}
      finally{active=false}
    };
    try{return await createOfficialReadBridge({operations:runtime.operations,searchOperations:runtime.searchOperations,invoke,orders,writeOptions})(tool,input,principal)}
    finally{
      if(transport&&!active){
        if(client)await client.close().catch(()=>{});
        // Close even if initialize failed before the client adopted transport.
        await transport.close().catch(()=>{});
      }
    }
  };
}

export function configureOfficialReadBridge({token,orders,writeOptions}){
  check(Number(process.versions.node.split('.')[0])>=24,'OFFICIAL_NODE_24_REQUIRED');
  check(typeof token==='string'&&token.length>=16&&token.length<=8192&&!/[\r\n]/.test(token),'MISSING_HOSTINGER_TOKEN');
  // Preserve startup's fail-closed package version check.
  const packagePath=require.resolve('@hostinger/mcp/package.json');
  const pkg=JSON.parse(readFileSync(packagePath,'utf8'));
  check(pkg.name==='@hostinger/mcp'&&pkg.version===OFFICIAL_VERSION,'OFFICIAL_VERSION_MISMATCH');
  return async function call(name,args,actor){
    scopes(actor);
    const runtime=await loadOfficialRuntime();
    const bridge=createOfficialRuntimeBridge({runtime,orders,writeOptions,makeTransport:()=>new runtime.StdioClientTransport({
      command:process.execPath,args:[runtime.entry,'--stdio'],
      env:{HOSTINGER_API_TOKEN:token,DEBUG:'false',API_BASE_URL:'https://developers.hostinger.com'},
      stderr:'ignore'
    })});
    return bridge(name,args,actor);
  };
}
