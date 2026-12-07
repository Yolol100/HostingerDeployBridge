import http from 'node:http';

// This is a separate process mode, not a second trusted host on the real app.
// Only the exact operator-configured, single-label Hostinger preview is allowed.
const PREVIEW_ORIGIN=/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.hostingersite\.com$/;
const LIVE_ORIGIN='https://ambient-red-salmon-75.hostingersite.com';
const HEADERS={
 'Cache-Control':'no-store',
 'Content-Type':'application/json; charset=utf-8',
 'X-Content-Type-Options':'nosniff',
 'Referrer-Policy':'no-referrer'
};

export function createPreviewHealthServer({publicUrl,appPublicUrl}){
 let appOrigin;
 try{appOrigin=appPublicUrl===undefined?undefined:new URL(appPublicUrl).origin;}
 catch{throw new Error('INVALID_PREVIEW_PUBLIC_URL');}
 if(typeof publicUrl!=='string'||!PREVIEW_ORIGIN.test(publicUrl)||new URL(publicUrl).origin!==publicUrl||
  publicUrl===LIVE_ORIGIN||appOrigin===publicUrl){
  throw new Error('INVALID_PREVIEW_PUBLIC_URL');
 }
 const expectedHost=new URL(publicUrl).host;
 const send=(res,status,body)=>{
  const bytes=Buffer.from(JSON.stringify(body));
  res.writeHead(status,{...HEADERS,'Content-Length':bytes.length});
  res.end(bytes);
 };
 return http.createServer({maxHeaderSize:4096,requestTimeout:10000,headersTimeout:5000},(req,res)=>{
  if(req.headers.host!==expectedHost||
   (req.headers.origin!==undefined&&req.headers.origin!==publicUrl)){
   return send(res,403,{error:'INVALID_HOST_OR_ORIGIN'});
  }
  if(req.method!=='GET'||req.url!=='/healthz')return send(res,404,{error:'NOT_FOUND'});
  return send(res,200,{status:'preview_health_only'});
 });
}

export function startPreviewHealthServer(env=process.env){
 const port=Number(env.PORT??3000);
 if(!Number.isInteger(port)||port<1||port>65535)throw new Error('INVALID_PORT');
 return createPreviewHealthServer({publicUrl:env.HMP_PREVIEW_PUBLIC_URL,appPublicUrl:env.HMP_PUBLIC_URL})
  .listen(port,'0.0.0.0',()=>console.log('Hostinger Manager Plus preview_health_only'));
}
