import {domain,need,GateError} from './security.mjs';
import {providerRoot} from './provider.mjs';

// Only reviewed, fixed actions. No command or PHP may come from tool arguments.
export const WP_CACHE_PHASES=new Set(['probe','rocket_page']);
const shell=s=>"'"+s.replaceAll("'","'\"'\"'")+"'";
const php=s=>"'"+s.replaceAll('\\','\\\\').replaceAll("'","\\'")+"'";
export function wpStagingCommand(site,root,phase){
 domain(site);providerRoot(root);need(WP_CACHE_PHASES.has(phase),'UNSUPPORTED_WP_CACHE_PHASE');
 const home='https://'+site+'/';
 const guard=`
 $expected_root=${php(root)};
 $expected_url=${php(home)};
 if (is_multisite() || realpath(ABSPATH) !== $expected_root || realpath(WP_CONTENT_DIR) !== $expected_root . '/wp-content'
   || untrailingslashit(get_option('home')) !== untrailingslashit($expected_url)
   || untrailingslashit(get_option('siteurl')) !== untrailingslashit($expected_url)) {
    WP_CLI::error('HMP_TARGET_UNVERIFIED');
 }
 $active=(array)get_option('active_plugins',[]);
 $rocket=in_array('wp-rocket/wp-rocket.php',$active,true) && function_exists('rocket_clean_files') && function_exists('_rocket_get_cache_dirs') && function_exists('_rocket_get_wp_rocket_cache_path');
 $elementor=in_array('elementor/elementor.php',$active,true) && did_action('elementor/loaded');
 `;
 const quote=`echo 'HMP_CACHE_RECEIPT:' . wp_json_encode(`;
 let action;
 if(phase==='probe'){
  action=`
   $cache=$rocket ? rtrim(_rocket_get_wp_rocket_cache_path(),'/') : '';
   $root_verified=$rocket && $cache===$expected_root.'/wp-content/cache/wp-rocket' && realpath($cache)===$cache;
   ${quote}['phase'=>'probe','rocket'=>$rocket,'rocket_root_verified'=>$root_verified,'elementor'=>$elementor]);`;
 }else{
  action=`
   if (!$rocket || !defined('WP_ROCKET_VERSION') || WP_ROCKET_VERSION !== '3.24.3') WP_CLI::error('HMP_ROCKET_UNAVAILABLE');
   $cache = rtrim(_rocket_get_wp_rocket_cache_path(),'/');
   if ($cache !== $expected_root.'/wp-content/cache/wp-rocket' || realpath($cache) !== $cache)
    WP_CLI::error('HMP_ROCKET_CACHE_ROOT_UNVERIFIED');
   if (apply_filters('rocket_url_no_dots',false)) WP_CLI::error('HMP_ROCKET_ALIAS_CONFIGURATION_UNVERIFIED');
   $host=parse_url($expected_url,PHP_URL_HOST);
   $dirs=_rocket_get_cache_dirs($host,$cache.'/');
   if (!$dirs) WP_CLI::error('HMP_ROCKET_CACHE_NOT_WARM');
   $entries=0;
   foreach ($dirs as $dir) {
     if ($dir !== $cache.'/'.$host || is_link($dir) || realpath($dir) !== $dir)
      WP_CLI::error('HMP_ROCKET_CACHE_HOST_UNVERIFIED');
     $tree=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::SELF_FIRST);
     foreach($tree as $file) if ($file->isLink() || ++$entries > 20000) WP_CLI::error('HMP_ROCKET_UNSAFE_CACHE_TREE');
   }
   if (!$entries) WP_CLI::error('HMP_ROCKET_CACHE_NOT_WARM');
   // WP Rocket 3.24 supports a hook-free, explicit URL list. No CDN or preload actions.
   if ((new ReflectionFunction('rocket_clean_files'))->getNumberOfParameters()<3)
    WP_CLI::error('HMP_ROCKET_EVENT_ISOLATION_UNVERIFIED');
   $result=rocket_clean_files([$expected_url],null,false);
   if (!is_array($result) || ($result[$expected_url]??false)!==true || file_exists($cache.'/'.$host))
    WP_CLI::error('HMP_ROCKET_PURGE_NOT_VERIFIED');
   ${quote}['phase'=>'rocket_page','verified'=>true]);
  `;
 }
 const opts=' --path='+shell(root)+' --url='+shell(home)+' --skip-themes --no-color --quiet';
 const run='wp'+opts+' eval '+shell(guard+action);
 return {command:run};
}
export function parseWpCacheReceipt(stdout,phase){
 need(typeof stdout==='string'&&Buffer.byteLength(stdout)<=16384,'WP_CACHE_STDOUT_LIMIT');
 const lines=stdout.split(/\r?\n/).filter(x=>x.startsWith('HMP_CACHE_RECEIPT:'));
 need(lines.length===1,'WP_CACHE_RECEIPT_MISSING');
 let x;try{x=JSON.parse(lines[0].slice('HMP_CACHE_RECEIPT:'.length));}catch{throw new GateError('WP_CACHE_OUTPUT_INVALID');}
 need(x?.phase===phase,'WP_CACHE_OUTPUT_INVALID');
 if(phase==='probe'){
  need(Object.keys(x).length===4&&typeof x.rocket==='boolean'&&typeof x.rocket_root_verified==='boolean'&&typeof x.elementor==='boolean'&&(!x.rocket_root_verified||x.rocket),'WP_CACHE_OUTPUT_INVALID');
  return {status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:x.rocket,wp_rocket_cache_root_verified:x.rocket_root_verified,elementor:x.elementor};
 }
 need(Object.keys(x).length===2&&x.verified===true,'WP_CACHE_OUTPUT_INVALID');
 return {status:'WP_ROCKET_PAGE_CACHE_VERIFIED'};
}
export function execFixedWp(client,command){
 return new Promise((resolve,reject)=>{
  client.exec(command,(e,channel)=>{
   if(e){reject(new GateError('WP_CLI_UNAVAILABLE'));return;}
   let total=0,out='',diagnostic='',signalled=false;
   const append=(b,keep)=>{
    if(!keep){if(diagnostic.length<4096)diagnostic+=b.toString('utf8').slice(0,4096-diagnostic.length);return;}
    total+=b.length;
    if(total>16384){reject(new GateError('WP_CACHE_STDOUT_LIMIT'));channel.close();return;}
    out+=b.toString('utf8');
   };
   channel.on('data',b=>append(b,true));
   channel.stderr.on('data',b=>append(b,false));
   channel.on('error',()=>reject(new GateError('WP_CLI_CHANNEL_FAILED')));
   channel.on('exit',(_code,signal)=>{if(signal)signalled=true;});
   channel.once('close',(code,signal)=>{
    if(code!==0||signal||signalled){
     const known=['HMP_TARGET_UNVERIFIED','HMP_ROCKET_UNAVAILABLE','HMP_ROCKET_CACHE_ROOT_UNVERIFIED','HMP_ROCKET_CACHE_NOT_WARM','HMP_ROCKET_ALIAS_CONFIGURATION_UNVERIFIED','HMP_ROCKET_CACHE_HOST_UNVERIFIED','HMP_ROCKET_UNSAFE_CACHE_TREE','HMP_ROCKET_EVENT_ISOLATION_UNVERIFIED','HMP_ROCKET_PURGE_NOT_VERIFIED'];
     const safe=known.find(x=>new RegExp('(?:^|\\s)'+x+'(?:\\s|$)').test(diagnostic));
     reject(new GateError(safe??'WP_CACHE_COMMAND_NOT_VERIFIED'));return;
    }
    resolve(out);
   });
  });
 });
}
