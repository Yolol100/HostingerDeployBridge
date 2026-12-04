import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {loadOfficialRuntime,createOfficialRuntimeBridge} from '../src/official-engine.mjs';

const site='fixture.example.test',token='synthetic-official-mcp-fixture-token',username='fixture_account';
const actor={scopes:new Set(['hosting:read'])};
const order=17;
test('real pinned upstream MCP process initializes, lists tools and executes scoped API reads against a loopback fixture', {timeout:45000},async t=>{
  const calls=[];
  let fail=false,spawned=0;
  const server=createServer((req,res)=>{
    const url=new URL(req.url,'http://localhost');
    calls.push({method:req.method,path:url.pathname,query:Object.fromEntries(url.searchParams),auth:req.headers.authorization});
    res.setHeader('Content-Type','application/json');
    if(req.headers.authorization!=='Bearer '+token||req.method!=='GET'){res.statusCode=403;return res.end('{"error":"unexpected request"}')}
    let data;
    if(fail){res.statusCode=403;return res.end('{"message":"synthetic provider refusal"}')}
    if(url.pathname==='/api/hosting/v1/websites'){
      if(url.searchParams.get('order_id')!==String(order)){res.statusCode=400;return res.end('{}')}
      data={data:[{domain:site,username,website_type:'wordpress',order_id:order,is_enabled:true,parent_domain:null,root_directory:'/home/fixture/domains/fixture.example.test/public_html'}],meta:{total:1,current_page:1}};
    }else if(url.pathname==='/api/hosting/v1/wordpress/installations'){
      if(url.searchParams.get('username')!==username||url.searchParams.get('domain')!==site){res.statusCode=400;return res.end('{}')}
      data=[{id:'fixture-wp',username,domain:site,is_valid:true,private:'must-not-return'}];
    }else if(url.pathname==='/api/hosting/v1/accounts/'+username+'/wordpress/fixture-wp/version')data={version:'6.9.0',vulnerabilities:[]};
    else if(url.pathname==='/api/hosting/v1/accounts/'+username+'/wordpress/fixture-wp/plugins')data=[{name:'fixture-plugin',title:'Fixture Plugin',version:'1.2.3',status:'active',vulnerabilities:[]}];
    else if(url.pathname==='/api/hosting/v1/accounts/'+username+'/wordpress/fixture-wp/themes')data=[];
    else{res.statusCode=404;return res.end('{}')}
    res.end(JSON.stringify(data));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const runtime=await loadOfficialRuntime();
  const bridge=createOfficialRuntimeBridge({runtime,orders:[order],makeTransport:()=>{
    spawned++;
    return new runtime.StdioClientTransport({command:process.execPath,args:[runtime.entry,'--stdio'],env:{HOSTINGER_API_TOKEN:token,DEBUG:'false',API_BASE_URL:'http://127.0.0.1:'+server.address().port,HTTP_PROXY:'',HTTPS_PROXY:'',ALL_PROXY:'',NO_PROXY:'127.0.0.1'},stderr:'ignore'});
  }});
  assert.equal((await bridge('official_catalog_audit',{},actor)).visible,424);
  assert.equal(spawned,0);
  const inventory=await bridge('official_wordpress_inventory',{},actor);
  assert.deepEqual(inventory.websites,[{site,enabled:true}]);
  assert.equal(spawned,1);
  const summary=await bridge('official_wordpress_site_summary',{site},actor);
  assert.equal(summary.core.version,'6.9.0');assert.equal(summary.plugins[0].name,'fixture-plugin');
  assert.ok(!JSON.stringify(summary).includes('must-not-return'));
  assert.equal(spawned,2);assert.equal(calls.length,6);
  assert.ok(calls.every(c=>c.method==='GET'&&c.auth==='Bearer '+token));
  await assert.rejects(bridge('execute',{operation:'hosting_websites_delete'},actor),/UNKNOWN_OR_DISABLED_TOOL/);
  assert.equal(spawned,2);
  fail=true;
  await assert.rejects(bridge('official_wordpress_inventory',{},actor),/UPSTREAM_OPERATION_FAILED/);
  assert.equal(spawned,3);
});
