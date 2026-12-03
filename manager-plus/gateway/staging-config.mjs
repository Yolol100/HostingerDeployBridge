// Non-secret, independently reviewed operator configuration.
// No target identifiers or key material are stored here.
export function stagingGateway(env){
 if(env.HMP_STAGING_CONFIG_APPROVED!=='true')throw Error('STAGING_CONFIGURATION_NOT_APPROVED');
 const slug=env.HMP_STAGING_WORKERS_SUBDOMAIN,subject=env.HMP_STAGING_SUBJECT,kid=env.HMP_STAGING_KEY_ID,backend=env.HMP_STAGING_BACKEND_ORIGIN;
 if(!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(slug??''))throw Error('INVALID_WORKERS_SUBDOMAIN');
 if(!/^[1-9][0-9]{2,19}$/.test(subject??'')||!/^[a-zA-Z0-9_-]{1,64}$/.test(kid??''))throw Error('INVALID_STAGE_IDENTITY');
 // Only the isolated provider-generated temporary HTTPS app domain is permitted.
 if(typeof backend!=='string'||!/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.hostingersite\.com$/.test(backend))throw Error('TEMPORARY_HOSTINGER_ORIGIN_REQUIRED');
 const name='webactueel-hostinger-mcp-staging',authName='webactueel-central-auth-staging';
 const origin='https://'+name+'.'+slug+'.workers.dev',issuer='https://'+authName+'.'+slug+'.workers.dev';
 return {name,authName,resource:origin+'/mcp',issuer,backend,tenant:'team-webactueel-staging',subject,kid};
}
