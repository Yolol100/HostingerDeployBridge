import {randomBytes} from 'node:crypto';
import {need,sha} from './security.mjs';
import {BINARY_QA_SHA256} from './sftp-stage-storage.mjs';

export const PROBE_NAME='download_binary_probe';
export const PROBE_URI='ui://hosting-manager-plus/binary-download-probe.html';
export const PROBE_ORIGIN='https://ambient-red-salmon-75.hostingersite.com';
const ROUTE='/_hmp/download-probe/';
const PNG=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGNgsKm48+EXAAiBA3tZR6ijAAAAAElFTkSuQmCC','base64');
const HEADERS={'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Robots-Tag':'noindex, nofollow','Content-Security-Policy':"default-src 'none'; sandbox"};
const TTL=120_000, CAP=16;
export const widgetMeta=Symbol('private widget-only metadata');

export function createBinaryDownloadProbe({origin, now=Date.now, stagingRead}){
 const tickets=new Map();
 const issue=async source=>{
  need(source==='self_test'||source==='staging_fixture','UNKNOWN_BINARY_PROBE_SOURCE');
  const bytes=source==='self_test'?PNG:await stagingRead?.();
  need(Buffer.isBuffer(bytes)&&bytes.length===72&&sha(bytes)===BINARY_QA_SHA256,'BINARY_PROBE_BYTES_UNVERIFIED');
  const current=now();
  for(const [k,t] of tickets)if(current>=t)tickets.delete(k);
  need(tickets.size<CAP,'BINARY_PROBE_BUSY');
  const token=randomBytes(32).toString('base64url');
  tickets.set(sha(token),current+TTL);
  return {
   status:'DOWNLOAD_PROBE_READY',source,size_bytes:bytes.length,sha256:BINARY_QA_SHA256,website_changed:false,
   [widgetMeta]:{binaryProbe:{href:origin+ROUTE+token,expires_at:current+TTL}}
  };
 };
 function serve(req,res){
  const url=req.url??'';
  if(!url.startsWith(ROUTE))return false;
  const suffix=url.slice(ROUTE.length);
  const key=/^[A-Za-z0-9_-]{43}$/.test(suffix)?sha(suffix):null;
  const expiry=key&&tickets.get(key);
  if(req.method!=='GET'||!expiry||now()>=expiry){
   if(expiry&&now()>=expiry)tickets.delete(key);
   res.writeHead(404,HEADERS);res.end();return true;
  }
  tickets.delete(key);
  // Deliberately emit the reviewed static fixture; never caller data or a path.
  res.writeHead(200,{...HEADERS,'Content-Type':'image/png','Content-Length':PNG.length,'Content-Disposition':'attachment; filename="hmp-proef.png"'});
  res.end(PNG);
  return true;
 }
 const html=`<!doctype html><html lang="nl"><meta charset="utf-8"><title>Hosting Manager Plus downloadproef</title>
 <p>Download het onschuldige PNG-proefbestand. Deze download werkt één keer.</p>
 <button id="download" type="button" disabled>Download proefbestand</button><p id="state" role="status"></p>
 <script>
 const b=document.getElementById('download'), status=document.getElementById('state');
 let current=null;
 function accept(input){
  const m=input?.binaryProbe;
  if(!m||typeof m.href!=='string'||!Number.isSafeInteger(m.expires_at)||Date.now()>=m.expires_at)return;
  const url=new URL(m.href);
  if(url.origin!==${JSON.stringify(origin)}||!/^\\/_hmp\\/download-probe\\/[A-Za-z0-9_-]{43}$/.test(url.pathname)||url.search||url.hash||url.username||url.password)return;
  current=m; b.disabled=false; status.textContent='';
 }
 function update(){try{
  const m=window.openai?.toolResponseMetadata;
  const tool=m?.mcp_tool_result??m?.call_tool_result;
  accept(tool?._meta??m);
 }catch{}}
 window.addEventListener('openai:set_globals',update);
 b.addEventListener('click',()=>{
  if(!current||Date.now()>=current.expires_at){b.disabled=true;status.textContent='Verlopen. Start de proef opnieuw.';return;}
  if(typeof window.openai?.openExternal!=='function'){status.textContent='Deze ChatGPT-weergave ondersteunt geen download.';return;}
  window.openai.openExternal({href:current.href,redirectUrl:false});
  b.disabled=true;current=null;status.textContent='Download aangevraagd.';
 });
 update();
 </script></html>`;
 return {issue,serve,resource:{uri:PROBE_URI,mimeType:'text/html;profile=mcp-app',text:html,_meta:{ui:{csp:{redirectDomains:[origin],connectDomains:[],resourceDomains:[]}}}}};
}
