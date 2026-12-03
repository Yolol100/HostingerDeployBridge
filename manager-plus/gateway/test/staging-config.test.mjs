import test from 'node:test';
import assert from 'node:assert/strict';
import {stagingGateway} from '../staging-config.mjs';
const fixture={HMP_STAGING_CONFIG_APPROVED:'true',HMP_STAGING_WORKERS_SUBDOMAIN:'local-fixture',HMP_STAGING_SUBJECT:'123456789',HMP_STAGING_KEY_ID:'fixture-key',HMP_STAGING_BACKEND_ORIGIN:'https://fixture.hostingersite.com'};
test('staging config exact separate resource, authority and isolated backend',()=>{
 assert.deepEqual(stagingGateway(fixture),{name:'webactueel-hostinger-mcp-staging',authName:'webactueel-central-auth-staging',resource:'https://webactueel-hostinger-mcp-staging.local-fixture.workers.dev/mcp',issuer:'https://webactueel-central-auth-staging.local-fixture.workers.dev',backend:'https://fixture.hostingersite.com',tenant:'team-webactueel-staging',subject:'123456789',kid:'fixture-key'});
});
test('staging config fails closed on missing or invalid authorization inputs',()=>{
 for(const [name,value] of [['HMP_STAGING_CONFIG_APPROVED','false'],['HMP_STAGING_WORKERS_SUBDOMAIN','evil.example'],['HMP_STAGING_SUBJECT','0'],['HMP_STAGING_KEY_ID','bad key'],['HMP_STAGING_BACKEND_ORIGIN','http://fixture.hostingersite.com'],['HMP_STAGING_BACKEND_ORIGIN','https://fixture.hostingersite.com/'],['HMP_STAGING_BACKEND_ORIGIN','https://fixture.hostingersite.com@evil.example'],['HMP_STAGING_BACKEND_ORIGIN','https://customer.example.com']]){
  assert.throws(()=>stagingGateway({...fixture,[name]:value}));
  const omitted={...fixture};delete omitted[name];assert.throws(()=>stagingGateway(omitted));
 }
});
