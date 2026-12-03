// Use the same OAuth provider version as the existing central auth server.
import {OAuthResourceServer,insufficientScope} from '@cloudflare/workers-oauth-provider';
import {env as bindings} from 'cloudflare:workers';
import {gatewayConfig,createGatewayHandler,importSigningKey} from './handler.mjs';
import {BRIDGE_SCOPE} from '../src/bridge-protocol.mjs';
const config=gatewayConfig(bindings);
export default new OAuthResourceServer({
 resourceMetadata:{resource:config.resource,authorization_servers:[config.issuer]},
 requiredScopes:[BRIDGE_SCOPE],
 validateToken:(env)=>env.AUTH_SERVER.validateToken,
 handler:{async fetch(request,env,context){
  if(!context.auth?.scope?.includes(BRIDGE_SCOPE))return insufficientScope(context.auth,[BRIDGE_SCOPE]);
  try{const key=await importSigningKey(env.HMP_SIGNING_PRIVATE_JWK);return await createGatewayHandler({config,key})(request,context);}
  catch{return new Response('Service unavailable',{status:503,headers:{'Cache-Control':'no-store'}});}
 }}
});
