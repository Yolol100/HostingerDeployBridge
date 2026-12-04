import {startProductionWorker} from './production-worker.mjs';
import {createBootstrapWorker} from './worker-bootstrap.mjs';
if(process.env.HMP_WORKER_BOOTSTRAP_CONFIG!==undefined){
 try{
  const {server}=createBootstrapWorker({config:JSON.parse(process.env.HMP_WORKER_BOOTSTRAP_CONFIG)});
  const port=Number(process.env.PORT??3000);
  if(!Number.isSafeInteger(port)||port<1||port>65535)throw Error('INVALID_PORT');
  server.listen(port,'0.0.0.0',()=>console.log('Hostinger Manager Plus Worker bootstrap diagnostics only'));
 }catch{
  // Never fall through to a configured mutation service.
  const env={PORT:process.env.PORT};startProductionWorker(env);
 }
}else startProductionWorker();
