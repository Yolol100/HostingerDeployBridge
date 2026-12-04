import http from 'node:http';
import {need,GateError,domain,safeUrl,obj} from './security.mjs';
import {HostingerProvider} from './provider.mjs';
import {ProductionInventoryProvider} from './production-provider.mjs';
import {ProductionStorage,productionPolicies} from './production-storage.mjs';
import {createProductionApprovalVerifier,createProductionDispatcher} from './production-actions.mjs';
import {createDurableApprovalLedger} from './production-approval-ledger.mjs';
import {createProductionStateProbe} from './production-state-probe.mjs';
import {createProductionWorkerVerifier,createProductionWorkerHandler,PRODUCTION_PATH} from './production-transport.mjs';

const parse=(env,key,fallback)=>env[key]===undefined?fallback:JSON.parse(env[key]);
const PREFLIGHT_ACTIONS=new Set(['production_preflight','production_read_exact_text','production_inspect_directory','production_state_probe_begin','production_state_probe_verify']);
function origin(raw){
 let u;try{u=new URL(raw)}catch{throw new GateError('INVALID_WORKER_ORIGIN')}
 safeUrl(raw,[u.hostname],false);need(u.origin===raw,'INVALID_WORKER_ORIGIN');return u.origin;
}
const clock=()=>Math.floor(Date.now()/1000);
export function configureProductionWorker({env=process.env,providerRequest,acquireExclusiveLease,now=clock}={}){
 const mode=env.HMP_WORKER_MODE??'preflight';
 need(['preflight','mutations'].includes(mode),'INVALID_WORKER_MODE');
 // An environment flag cannot prove exclusivity. The deployed entrypoint
 // deliberately supports only preflight until a real lease mechanism is proven.
 need(mode!=='mutations'||typeof acquireExclusiveLease==='function','WORKER_EXCLUSIVE_LEASE_PROVIDER_REQUIRED');
 need(env.HMP_WORKER_DURABLE_STATE_CONFIRMED==='true','WORKER_DURABLE_STATE_REQUIRED');
 const publicUrl=origin(env.HMP_WORKER_PUBLIC_URL),manager=origin(env.HMP_WORKER_MANAGER_ORIGIN),audience=publicUrl+PRODUCTION_PATH;
 const policies=productionPolicies(parse(env,'HMP_WORKER_PRODUCTION_POLICIES',[]));
 const orders=[...new Set([...policies.values()].map(p=>p.order))];
 need(orders.length===1,'WORKER_REQUIRES_SINGLE_HOSTING_ACCOUNT');
 const allowedSites=parse(env,'HMP_WORKER_ALLOWED_SITES',[]);
 need(Array.isArray(allowedSites)&&allowedSites.length===policies.size&&new Set(allowedSites.map(x=>x.site)).size===policies.size,'WORKER_SITE_REGISTRY_MISMATCH');
 for(const row of allowedSites){obj(row,['site','subjects']);need(policies.has(domain(row.site)),'WORKER_SITE_REGISTRY_MISMATCH')}
 const provider=new ProductionInventoryProvider({provider:new HostingerProvider({token:env.HMP_WORKER_HOSTINGER_API_TOKEN,orders,...(providerRequest?{request:providerRequest}:{})}),policies});
 const downloadHosts=parse(env,'HMP_WORKER_DOWNLOAD_HOSTS',[]);
 need(Array.isArray(downloadHosts)&&downloadHosts.length<=30&&downloadHosts.every(h=>domain(h)===h),'INVALID_DOWNLOAD_HOSTS');
 const storage=new ProductionStorage({provider,policies,stateDir:env.HMP_WORKER_PRIVATE_STATE_DIR,enabled:true,liveEnabled:true,downloadHosts});
 const transportKey=parse(env,'HMP_WORKER_MANAGER_PUBLIC_JWK',null);
 const consume=createDurableApprovalLedger({storage,namespace:'transport',now});
 const authenticate=createProductionWorkerVerifier({issuer:manager+'/',audience,publicJwk:transportKey,kid:env.HMP_WORKER_MANAGER_KEY_ID,allowedSites,consume,now});
 let authorizeApproval=async()=>false;
 if(mode==='mutations'){
   const publicJwk=parse(env,'HMP_WORKER_APPROVAL_PUBLIC_JWK',null);
   need(publicJwk?.n&&publicJwk.n!==transportKey?.n,'APPROVAL_KEY_MUST_BE_SEPARATE');
   authorizeApproval=createProductionApprovalVerifier({issuer:env.HMP_WORKER_APPROVAL_ISSUER,audience,publicJwk,kid:env.HMP_WORKER_APPROVAL_KEY_ID,consume:createDurableApprovalLedger({storage,now}),now});
 }
 const dispatch=createProductionDispatcher({storage,authorizeApproval,stateProbe:createProductionStateProbe({storage,now}),acquireExclusiveLease:async target=>{
   need(mode==='mutations','WORKER_PREFLIGHT_ONLY');
   // The adapter must hold the real environmental lease until release.
   return await acquireExclusiveLease(target);
 },verifyRuntime:async v=>{
   if(mode==='preflight')need(PREFLIGHT_ACTIONS.has(v.action),'WORKER_PREFLIGHT_ONLY');
   if(v.action.includes('directory'))await storage.directoryScope(v.site,v.path);
   else await storage.scope(v.site,v.path);
   if(v.destination)await storage.scope(v.site,v.destination);
   await storage.privateState();
   return true;
 }});
 const handle=createProductionWorkerHandler({audience,authenticate,dispatch});
 const server=http.createServer({maxHeaderSize:32768,requestTimeout:30000,headersTimeout:10000},async(req,res)=>{
   try{
    if(req.headers.host!==new URL(publicUrl).host)return res.writeHead(403).end();
    if(req.method==='GET'&&req.url==='/healthz'){
     // A configured process is not evidence of filesystem or write access.
     const body=JSON.stringify({service:'Hostinger Manager Plus Worker',mode,status:'configured',write_access_verified:false});
     return res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Length':Buffer.byteLength(body)}).end(body);
    }
    await handle(req,res);
   }catch{if(!res.headersSent)res.writeHead(500,{'Cache-Control':'no-store'});res.end();}
 });
 server.keepAliveTimeout=5000;server.maxConnections=50;
 return {server,storage,mode};
}
// A newly deployed worker with missing or invalid configuration must not
// expose any authenticated dispatch, filesystem operation, or secret details.
export function productionWorkerStartup({env=process.env}={}){
 try{return {...configureProductionWorker({env}),ready:true}}
 catch{
  const server=http.createServer({maxHeaderSize:16384,requestTimeout:10000,headersTimeout:5000},(req,res)=>{
    const body=JSON.stringify(req.method==='GET'&&req.url==='/healthz'
      ?{service:'Hostinger Manager Plus Worker',status:'setup_required',mode:'disabled',write_access_verified:false}
      :{error:'SETUP_REQUIRED'});
    res.writeHead(503,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Length':Buffer.byteLength(body)});
    res.end(body);
  });
  server.keepAliveTimeout=5000;server.maxConnections=20;
  return {server,ready:false,mode:'disabled'};
 }
}
export function startProductionWorker(env=process.env){
 const {server,mode,ready}=productionWorkerStartup({env});
 const port=Number(env.PORT??3000);need(Number.isSafeInteger(port)&&port>0&&port<=65535,'INVALID_PORT');
 return server.listen(port,'0.0.0.0',()=>console.log('Hostinger Manager Plus Worker '+mode+' '+(ready?'configured':'setup_required')));
}
