import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

// Optional first integration batch. The official CLI performs every API call.
// Never pass an incoming ChatGPT token to Hostinger or enable generic writes.
export const OFFICIAL_VERSION = '6.10.0';
const INVENTORY = 'hosting_websites_list';
const PAGE_SIZE = 100;
const MAX_PAGES = 100;
const fail = code => { const error = new Error(code); error.code = code; throw error; };
const check = (condition, code) => { if (!condition) fail(code); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const safeDomain = value => typeof value === 'string' && value.length <= 253 && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(value) && !value.includes('..') && value.includes('.');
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
  return { version: OFFICIAL_VERSION, total: seen.size, visible, hidden, groups, enabled_execute: [INVENTORY], remaining_visible: visible - 1, production_writes_enabled: false };
}

function parseResult(response) {
  check(object(response) && response.isError !== true, 'UPSTREAM_OPERATION_FAILED');
  if (object(response.structuredContent) || Array.isArray(response.structuredContent)) return response.structuredContent;
  const parts = response.content;
  check(Array.isArray(parts) && parts.length === 1 && parts[0]?.type === 'text' && typeof parts[0].text === 'string', 'INVALID_UPSTREAM_RESPONSE');
  check(Buffer.byteLength(parts[0].text) <= 8 * 1024 * 1024, 'UPSTREAM_RESPONSE_TOO_LARGE');
  try { return JSON.parse(parts[0].text); } catch { fail('INVALID_UPSTREAM_RESPONSE'); }
}

export function createOfficialReadBridge({ operations, searchOperations, invoke, orders }) {
  const receipt = catalogReceipt(operations);
  check(typeof searchOperations === 'function' && typeof invoke === 'function', 'INVALID_UPSTREAM_ADAPTER');
  check(Array.isArray(orders) && orders.length > 0 && orders.length <= 100 && orders.every(id => Number.isSafeInteger(id) && id > 0) && new Set(orders).size === orders.length, 'INVALID_ORDER_SCOPE');
  const approved = [...orders];
  return async function call(name, args, actor) {
    scopes(actor);
    if (name === 'official_catalog_audit') {
      plainArgs(args, []);
      return structuredClone(receipt);
    }
    if (name === 'official_search') {
      plainArgs(args, ['query','limit']);
      const limit = args.limit ?? 5;
      check(typeof args.query === 'string' && args.query.length <= 150 && /[a-z0-9]/i.test(args.query) && Number.isInteger(limit) && limit >= 1 && limit <= 20, 'INVALID_QUERY');
      const hits = searchOperations(operations, args.query, limit);
      check(Array.isArray(hits) && hits.length <= limit, 'INVALID_UPSTREAM_SEARCH');
      return { operations: hits.map(op => ({ ...op, enabled_in_manager_plus: op.operation === INVENTORY, execution: op.operation === INVENTORY ? 'official_wordpress_inventory' : 'POLICY_NOT_IMPLEMENTED' })) };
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
export function configureOfficialReadBridge({ token, orders }) {
  check(Number(process.versions.node.split('.')[0]) >= 24, 'OFFICIAL_NODE_24_REQUIRED');
  check(typeof token === 'string' && token.length >= 16 && token.length <= 8192 && !/[\r\n]/.test(token), 'MISSING_HOSTINGER_TOKEN');
  const packagePath = require.resolve('@hostinger/mcp/package.json');
  const pkg = JSON.parse(readFileSync(packagePath, 'utf8'));
  check(pkg.name === '@hostinger/mcp' && pkg.version === OFFICIAL_VERSION, 'OFFICIAL_VERSION_MISMATCH');
  const root = dirname(packagePath), entry = join(root, 'src/servers/all.js');
  const upstreamRequire = createRequire(packagePath);
  const load = file => import(pathToFileURL(file).href);
  let pending;
  return async function call(name, args, actor) {
    scopes(actor);
    if (!pending) pending = (async () => {
      const [{ default: operations }, { searchOperations }, { Client }, { StdioClientTransport }] = await Promise.all([
        load(join(root, 'src/core/tools/all.js')),
        load(join(root, 'src/core/catalog.js')),
        load(upstreamRequire.resolve('@modelcontextprotocol/sdk/client/index.js')),
        load(upstreamRequire.resolve('@modelcontextprotocol/sdk/client/stdio.js'))
      ]);
      // One process per inventory invocation; no external listener, no shell, no secrets in argv.
      return async (tool, input, principal) => {
        const client = new Client({ name: 'hostinger-manager-plus', version: '0.3.2' });
        let transport, connected = false;
        const invoke = async (method, params) => {
          if (!connected) {
            transport = new StdioClientTransport({ command: process.execPath, args: [entry, '--stdio'], env: { HOSTINGER_API_TOKEN: token, DEBUG: 'false', API_BASE_URL: 'https://developers.hostinger.com' }, stderr: 'ignore' });
            await client.connect(transport, { timeout: 15000 });
            connected = true;
          }
          return client.callTool({ name: method, arguments: params }, undefined, { timeout: 15000 });
        };
        try { return await createOfficialReadBridge({ operations, searchOperations, invoke, orders })(tool, input, principal); }
        finally { if (transport) await client.close().catch(() => {}); }
      };
    })().catch(error => { pending = undefined; throw error; });
    return (await pending)(name, args, actor);
  };
}
