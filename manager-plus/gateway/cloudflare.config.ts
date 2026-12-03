// Explicit staging candidate; fixtures are local verification only.
import { bindings, defineConfig } from 'cf/config';
import { stagingGateway } from './staging-config.mjs';
export default defineConfig(({mode,isPreview})=>{
 if(isPreview||!['fixture','auth-fixture','staging'].includes(mode))throw Error('Only isolated fixture or explicitly configured staging builds are allowed');
 if(mode==='staging'){
  const stage=stagingGateway(process.env);
  return {worker:{name:stage.name,entrypoint:'./worker.mjs',compatibilityDate:'2026-11-22',compatibilityFlags:['nodejs_compat','global_fetch_strictly_public'],observability:{enabled:false},env:{
   HMP_MCP_RESOURCE:bindings.text(stage.resource),
   HMP_AUTH_ISSUER:bindings.text(stage.issuer),
   HMP_BACKEND_ORIGIN:bindings.text(stage.backend),
   HMP_TENANT:bindings.text(stage.tenant),
   HMP_SUBJECT:bindings.text(stage.subject),
   HMP_KEY_ID:bindings.text(stage.kid),
   HMP_SIGNING_PRIVATE_JWK:bindings.secret(),
   AUTH_SERVER:bindings.worker({worker:stage.authName})
  }}};
 }
 if(mode==='auth-fixture')return {worker:{name:'hmp-local-oauth-fixture',entrypoint:'./test/auth-fixture.mjs',compatibilityDate:'2026-11-22',compatibilityFlags:['nodejs_compat','global_fetch_strictly_public'],env:{}}};
 return {worker:{name:'hmp-fixture-gateway',entrypoint:'./worker.mjs',compatibilityDate:'2026-11-22',compatibilityFlags:['nodejs_compat','global_fetch_strictly_public'],env:{
  HMP_MCP_RESOURCE:bindings.text('https://gateway.example.test/mcp'),
  HMP_AUTH_ISSUER:bindings.text('https://auth.example.test'),
  HMP_BACKEND_ORIGIN:bindings.text('https://backend.example.test'),
  HMP_TENANT:bindings.text('fixture-tenant'),
  HMP_SUBJECT:bindings.text('123456789'),
  HMP_KEY_ID:bindings.text('fixture-key'),
  AUTH_SERVER:bindings.worker({worker:'hmp-fixture-auth'})
 }}};
});
