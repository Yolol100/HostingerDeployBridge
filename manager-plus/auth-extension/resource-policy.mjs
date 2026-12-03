// Scope and audience policy for a separate, explicitly approved staging resource.
// The second argument must come from reviewed server configuration, never from an OAuth client.
export const HOSTING_READ_SCOPE='hosting:read';
function validResource(value){
 if(typeof value!=='string')return false;
 try{const u=new URL(value);return u.protocol==='https:'&&u.href===value&&u.pathname==='/mcp'&&!u.username&&!u.password&&!u.port&&!u.search&&!u.hash;}catch{return false;}
}
export function resourcePolicy(env,approvedHostingResource){
 const primary=env.MCP_SERVER_URL;
 if(!validResource(primary))throw Error('PRIMARY_RESOURCE_REQUIRED');
 const enabled=env.HMP_ENABLE_HOSTING_RESOURCE==='true';
 if(!enabled)return {resources:[primary],scopesSupported:['sites:read','offline_access'],defaultResource:primary,legacyGrantResource:primary,accept:()=>true};
 const hosting=env.HMP_HOSTING_RESOURCE;
 if(env.DEPLOYMENT_MODE!=='staging'||!validResource(approvedHostingResource)||hosting!==approvedHostingResource||hosting===primary)throw Error('UNAPPROVED_HOSTING_RESOURCE');
 return {resources:[primary,hosting],scopesSupported:['sites:read',HOSTING_READ_SCOPE,'offline_access'],defaultResource:primary,legacyGrantResource:primary,
  accept(request){const scope=request?.scope;if(!Array.isArray(scope)||scope.some(x=>typeof x!=='string'))return false;
   if(request.resource===primary)return scope.every(x=>['sites:read','offline_access'].includes(x));
   return request.resource===hosting&&scope.includes(HOSTING_READ_SCOPE)&&scope.every(x=>[HOSTING_READ_SCOPE,'offline_access'].includes(x));
  }
 };
}
