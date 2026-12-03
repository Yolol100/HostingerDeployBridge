// TEST ONLY. Synthetic identity and local .test URLs; never a production login server.
import { OAuthAuthorizationServer } from '@cloudflare/workers-oauth-provider';
import { WorkerEntrypoint } from 'cloudflare:workers';
import { resourcePolicy } from '../../auth-extension/resource-policy.mjs';
const ISSUER='https://auth.example.test',WP='https://wordpress.example.test/mcp',HOSTING='https://gateway.example.test/mcp';
const policy=resourcePolicy({MCP_SERVER_URL:WP,DEPLOYMENT_MODE:'staging',HMP_ENABLE_HOSTING_RESOURCE:'true',HMP_HOSTING_RESOURCE:HOSTING},HOSTING);
const {accept,...configuration}=policy;
const provider=new OAuthAuthorizationServer({issuer:ISSUER,...configuration,clientIdMetadataDocumentEnabled:true,clientRegistrationEndpoint:'/oauth/register'});
const allowed=(request)=>accept(request);
const subject='123456789';
export default class LocalAuthFixture extends WorkerEntrypoint{
 async fetch(request){
  if(this.env.HMP_FIXTURE_MODE!=='local-only'||new URL(request.url).origin!==ISSUER)return new Response('Fixture only',{status:403});
  try{
   const url=new URL(request.url),oauth=provider.getOAuthApi(this.env);
   if(url.pathname==='/authorize'){
    if(request.method==='GET'){
     const parsed=await oauth.parseAuthRequest(request);
     if(!allowed(parsed))return new Response('Scope/resource denied',{status:403});
     const tx=await oauth.beginConsent(parsed);
     const headers=new Headers(tx.headers);headers.set('Content-Type','application/json');
     return new Response(JSON.stringify({handle:tx.handle}),{headers});
    }
    if(request.method!=='POST')return new Response('Method not allowed',{status:405});
    const form=await request.formData(),handle=form.get('handle');
    if(form.get('decision')==='deny'){
     const denied=await oauth.denyConsent(request,handle);
     return new Response(null,{status:302,headers:denied.headers});
    }
    if(form.get('decision')!=='approve')return new Response('Invalid decision',{status:400});
    const approved=await oauth.approveConsent(request,handle);
    if(!allowed(approved.request))return new Response('Scope/resource denied',{status:403});
    // This synthetic principal replaces upstream login ONLY in the local fixture.
    const {redirectTo}=await oauth.completeAuthorization({request:approved.request,userId:subject,scope:approved.request.scope,metadata:{},props:{userId:subject,tenantId:'fixture-tenant'}});
    const headers=new Headers(approved.headers);headers.set('Location',redirectTo);
    return new Response(null,{status:302,headers});
   }
   return await provider.fetch(request,this.env,this.ctx);
  }catch{return new Response('Local OAuth request rejected',{status:400});}
 }
 async validateToken(resource,token){
  if(this.env.HMP_FIXTURE_MODE!=='local-only'||!policy.resources.includes(resource))return null;
  const claims=await provider.validateToken(resource,token,this.env);
  if(!claims||claims.audience!==resource||!allowed({resource,scope:claims.scope}))return null;
  return claims;
 }
}
