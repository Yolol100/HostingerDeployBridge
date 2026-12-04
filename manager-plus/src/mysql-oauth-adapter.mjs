const TABLE='hmp_oauth_entities';

export async function initializeOAuthStorage(pool){
 await pool.execute(`CREATE TABLE IF NOT EXISTS ${TABLE} (
  model VARCHAR(64) NOT NULL,
  entity_id VARCHAR(255) NOT NULL,
  payload LONGTEXT NOT NULL,
  expires_at BIGINT NULL,
  consumed_at BIGINT NULL,
  uid VARCHAR(255) NULL,
  user_code VARCHAR(255) NULL,
  grant_id VARCHAR(255) NULL,
  PRIMARY KEY (model, entity_id),
  KEY hmp_oauth_uid (model, uid),
  KEY hmp_oauth_user_code (model, user_code),
  KEY hmp_oauth_grant_id (grant_id),
  KEY hmp_oauth_expiry (expires_at)
 ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`);
 await pool.execute(`CREATE TABLE IF NOT EXISTS hmp_oauth_github_states (
  state_hash CHAR(64) NOT NULL PRIMARY KEY,
  interaction_uid VARCHAR(255) NOT NULL,
  expires_at BIGINT NOT NULL,
  KEY hmp_oauth_state_expiry (expires_at)
 ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`);
 await pool.execute(`CREATE TABLE IF NOT EXISTS hmp_oauth_interaction_csrf (
  interaction_uid VARCHAR(255) NOT NULL PRIMARY KEY,
  token_hash CHAR(64) NOT NULL,
  expires_at BIGINT NOT NULL,
  KEY hmp_oauth_csrf_expiry (expires_at)
 ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`);
}

const grantable=new Set(['AccessToken','AuthorizationCode','RefreshToken','DeviceCode','BackchannelAuthenticationRequest','PreAuthorizedCode']);
const epoch=()=>Math.floor(Date.now()/1000);

export class MysqlOAuthAdapter{
 constructor(pool,model){this.pool=pool;this.model=model;}
 async upsert(id,payload,expiresIn){
  const expiresAt=Number.isFinite(expiresIn)?epoch()+expiresIn:null;
  const uid=this.model==='Session'&&typeof payload.uid==='string'?payload.uid:null;
  const userCode=grantable.has(this.model)&&typeof payload.userCode==='string'?payload.userCode:null;
  const grantId=grantable.has(this.model)&&typeof payload.grantId==='string'?payload.grantId:null;
  await this.pool.execute(
   `INSERT INTO ${TABLE} (model,entity_id,payload,expires_at,consumed_at,uid,user_code,grant_id)
    VALUES (?,?,?,?,NULL,?,?,?) ON DUPLICATE KEY UPDATE payload=VALUES(payload),expires_at=VALUES(expires_at),consumed_at=NULL,uid=VALUES(uid),user_code=VALUES(user_code),grant_id=VALUES(grant_id)`,
   [this.model,String(id),JSON.stringify(payload),expiresAt,uid,userCode,grantId]
  );
 }
 async find(id){
  const [rows]=await this.pool.execute(`SELECT payload,expires_at,consumed_at FROM ${TABLE} WHERE model=? AND entity_id=? LIMIT 1`,[this.model,String(id)]);
  const row=rows[0];if(!row||row.expires_at!==null&&Number(row.expires_at)<=epoch())return undefined;
  let payload;try{payload=JSON.parse(row.payload);}catch{return undefined;}
  if(row.consumed_at!==null)payload.consumed=Number(row.consumed_at);
  return payload;
 }
 async findByUid(uid){
  const [rows]=await this.pool.execute(`SELECT entity_id FROM ${TABLE} WHERE model='Session' AND uid=? AND (expires_at IS NULL OR expires_at>?) LIMIT 1`,[String(uid),epoch()]);
  return rows[0]?this.find(rows[0].entity_id):undefined;
 }
 async findByUserCode(userCode){
  const [rows]=await this.pool.execute(`SELECT entity_id FROM ${TABLE} WHERE model=? AND user_code=? AND (expires_at IS NULL OR expires_at>?) LIMIT 1`,[this.model,String(userCode),epoch()]);
  return rows[0]?this.find(rows[0].entity_id):undefined;
 }
 async consume(id){
  await this.pool.execute(`UPDATE ${TABLE} SET consumed_at=? WHERE model=? AND entity_id=? AND consumed_at IS NULL AND (expires_at IS NULL OR expires_at>?)`,[epoch(),this.model,String(id),epoch()]);
 }
 async destroy(id){await this.pool.execute(`DELETE FROM ${TABLE} WHERE model=? AND entity_id=?`,[this.model,String(id)]);}
 async revokeByGrantId(grantId){await this.pool.execute(`DELETE FROM ${TABLE} WHERE grant_id=?`,[String(grantId)]);}
}

export const OAUTH_TABLES=Object.freeze([TABLE,'hmp_oauth_github_states','hmp_oauth_interaction_csrf']);
