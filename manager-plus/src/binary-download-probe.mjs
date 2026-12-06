import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {need,sha} from './security.mjs';
import {BINARY_QA_SHA256} from './sftp-stage-storage.mjs';

export const PROBE_NAME='download_binary_probe';
export const PROBE_URI_LEGACY='ui://hosting-manager-plus/binary-download-probe.html';
export const PROBE_URI='ui://hosting-manager-plus/binary-download-probe-v2.html';
export const STATIC_PROBE_URI='ui://hosting-manager-plus/static-card-probe-v1.html';
export const PROBE_ORIGIN='https://ambient-red-salmon-75.hostingersite.com';
const ROUTE='/_hmp/download-probe/';
const PNG=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGNgsKm48+EXAAiBA3tZR6ijAAAAAElFTkSuQmCC','base64');
const HEADERS={'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Robots-Tag':'noindex, nofollow','Content-Security-Policy':"default-src 'none'; sandbox"};
const TTL=120_000, CAP=16;
export const widgetMeta=Symbol('private widget-only metadata');

// A control for resource rendering, deliberately independent of link issuance and the UI bridge.
export function createStaticCardProbe(){
 return {
  issue(source){need(source==='self_test','UNKNOWN_BINARY_PROBE_SOURCE');return {status:'STATIC_CARD_PROBE_READY',website_changed:false};},
  serve(){return false;},
  resource:{uri:STATIC_PROBE_URI,mimeType:'text/html;profile=mcp-app',
   text:'<!doctype html><html lang="nl"><head><meta charset="utf-8"><title>Kaartproef</title></head><body><main><h1>HMP-kaartproef</h1><p>Statische controle 54-K</p></main></body></html>'}
 };
}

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
 const widgetCode=readFileSync(new URL('../dist/binary-probe-widget.js',import.meta.url),'utf8');
 // Escape a closing script boundary if it occurs in generated JS strings.
 const escapeAttr=v=>v.replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;');
 const html=`<!doctype html><html lang="nl"><meta charset="utf-8"><title>Hosting Manager Plus downloadproef</title>
 <main data-download-origin="${escapeAttr(origin)}">
 <p>Download het onschuldige PNG-proefbestand. Deze download werkt één keer.</p>
 <button id="download" type="button" disabled>Download proefbestand</button><p id="state" role="status"></p>
 </main><script type="module">${widgetCode.replace(/<\/script/gi,'<\\/script')}</script></html>`;
 return {issue,serve,resource:{uri:PROBE_URI,mimeType:'text/html;profile=mcp-app',text:html,_meta:{ui:{csp:{redirectDomains:[origin],connectDomains:[],resourceDomains:[]}}}}};
}

// Separate control: a standard MCP resource link, no UI cards, private URLs,
// staging files, user data or client-provided path. Only this public fixture.
export const LINK_PROBE_NAME='download_synthetic_png_link';
export const LINK_PROBE_PATH='/_hmp/synthetic-fixture/v1/hmp-proef.png';
export const LINK_PROBE_RAW_PATH='/_hmp/synthetic-fixture/v1/download/hmp-proef.bin';
const CHATGPT_LINK_QUERY='?utm_source=chatgpt.com';
export const binaryResourceLink=Symbol('reviewed synthetic MCP resource link');
export function createSyntheticLinkProbe({origin}){
 const href=origin+LINK_PROBE_RAW_PATH, filename='hmp-proef.bin';
 return {
  issue(){
   return {status:'SYNTHETIC_DOWNLOAD_LINK_READY',href,filename,
    size_bytes:PNG.length,sha256:BINARY_QA_SHA256,website_changed:false,
    [binaryResourceLink]:{type:'resource_link',uri:href,name:filename,mimeType:'application/octet-stream',size:PNG.length}};
  },
  serve(req,res){
   // ChatGPT adds this exact marker to displayed links. Reject everything
   // else; the marker never selects a file, changes headers or grants access.
   const raw=req.url===LINK_PROBE_RAW_PATH||req.url===LINK_PROBE_RAW_PATH+CHATGPT_LINK_QUERY;
   if(req.method!=='GET'||!raw&&req.url!==LINK_PROBE_PATH)return false;
   res.writeHead(200,{...HEADERS,'Content-Type':raw?'application/octet-stream':'image/png','Content-Length':PNG.length,'Content-Disposition':`attachment; filename="${raw?filename:'hmp-proef.png'}"`,...(raw?{'Cache-Control':'private, no-store, no-transform','X-Hmp-Fixture-Route':'opaque-v1'}:{})});
   res.end(PNG);
   return true;
  },
 };
}

// Diagnostic only: the fixed public-safe fixture is transferred inside the
// authenticated MCP result. Its opaque URI is metadata, not an HTTP route.
export const PRIVATE_PROBE_NAME='download_private_synthetic_blob';
export const PRIVATE_PROBE_URI='urn:hmp:synthetic:download-proof.bin';
export const privateProbeContent=Symbol('authenticated synthetic embedded blob');
export function createPrivateSyntheticProbe(owner){
 need(typeof owner==='string'&&owner.length>0,'PRIVATE_PROBE_OWNER_REQUIRED');
 return actor=>{
  need(actor?.subject===owner&&actor.scopes?.has('hosting:read'),'INSUFFICIENT_SCOPE');
  need(PNG.length===72&&sha(PNG)===BINARY_QA_SHA256,'BINARY_PROBE_BYTES_UNVERIFIED');
  return {status:'PRIVATE_SYNTHETIC_BLOB_RETURNED',filename:'download-proof.bin',size_bytes:PNG.length,sha256:BINARY_QA_SHA256,
   website_changed:false,[privateProbeContent]:{type:'resource',resource:{
    uri:PRIVATE_PROBE_URI,mimeType:'application/octet-stream',blob:PNG.toString('base64')
   }}};
 };
}
