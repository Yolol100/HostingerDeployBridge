// Local verification only. This configuration must never be deployed.
import { bindings, defineConfig } from 'cf/config';
export default defineConfig(({mode,isPreview})=>{
 if(mode!=='fixture'||isPreview)throw Error('Only the isolated fixture build is allowed');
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
