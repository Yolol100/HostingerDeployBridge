import {domain,need,GateError} from './security.mjs';
import {providerRoot} from './provider.mjs';

// Only reviewed, fixed actions. No command or PHP may come from tool arguments.
export const WP_CACHE_PHASES=new Set(['probe','elementor_css']);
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
 const rocketDiagnostic=`
  $rocket_status='inactive';
  $cache=$expected_root.'/wp-content/cache/wp-rocket';
  $host=parse_url($expected_url,PHP_URL_HOST);
  $dirs=[];
  if ($rocket) {
   $rocket_status='unsafe_path';
   $container=dirname($cache);
   if (rtrim(_rocket_get_wp_rocket_cache_path(),'/')===$cache
    && realpath($container)===$container && is_readable($container) && is_executable($container)
    && !is_link($cache)) {
     $children=scandir($container);
     if (is_array($children) && !in_array(basename($cache),$children,true)) $rocket_status='directory_absent';
     elseif (realpath($cache)===$cache && is_dir($cache) && is_readable($cache) && is_executable($cache)
       && !apply_filters('rocket_url_no_dots',false)) {
      $children=scandir($cache);
      if (is_array($children)) {
       $dirs=_rocket_get_cache_dirs($host,$cache.'/');
       if (!$dirs && !in_array($host,$children,true)) $rocket_status='host_absent';
       elseif ($dirs && count($dirs)===1 && reset($dirs)===$cache.'/'.$host && !is_link($cache.'/'.$host)
         && realpath($cache.'/'.$host)===$cache.'/'.$host && is_dir($cache.'/'.$host)) $rocket_status='host_verified';
      }
     }
   }
  }
 `;
 const elementorHooks=`
  $rocket_clear_hook=false;
  $unknown_clear_hooks=0;
  $generate_blocked=false;
  if ($elementor) {
   global $wp_filter;
   foreach (($wp_filter['elementor/core/files/clear_cache']->callbacks??[]) as $callbacks) {
    foreach ($callbacks as $callback) {
     $fn=$callback['function']??null;
     if ($rocket && defined('WP_ROCKET_VERSION') && WP_ROCKET_VERSION==='3.24.3'
      && is_array($fn) && count($fn)===2 && is_object($fn[0])
      && get_class($fn[0])==='WP_Rocket\\ThirdParty\\Plugins\\PageBuilder\\Elementor' && $fn[1]==='clear_cache'
      && (new ReflectionMethod($fn[0],'clear_cache'))->getFileName()===$expected_root.'/wp-content/plugins/wp-rocket/inc/ThirdParty/Plugins/PageBuilder/Elementor.php')
      $rocket_clear_hook=true;
     else ++$unknown_clear_hooks;
    }
   }
   foreach (['elementor/core/files/after_generate_css','elementor/files/file_name','elementor/core/files/generate_css/batch_size'] as $hook)
    if (has_filter($hook)!==false) $generate_blocked=true;
  }
 `;
 const dbGuard=`
  global $wpdb;
  $stored=$wpdb->get_col($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name IN (%s,%s)",'home','siteurl'));
  if (count($stored)!==2 || array_filter($stored,fn($v)=>untrailingslashit($v)!==untrailingslashit($expected_url)))
   WP_CLI::error('HMP_TARGET_DATABASE_UNVERIFIED');
 `;
 let action;
 if(phase==='probe'){
  action=rocketDiagnostic+elementorHooks+`
   ${quote}['phase'=>'probe','rocket'=>$rocket,'rocket_status'=>$rocket_status,'elementor'=>$elementor,'rocket_clear_hook'=>$rocket_clear_hook,'other_clear_hooks'=>min(100,$unknown_clear_hooks),'generate_blocked'=>$generate_blocked]);`;
 }else{
  action=dbGuard+elementorHooks+`
   if (!$elementor || !defined('ELEMENTOR_VERSION') || ELEMENTOR_VERSION!=='4.0.1'
    || !is_callable(['Elementor\\Core\\Files\\Base','get_base_uploads_dir'])
    || !is_callable([Elementor\\Plugin::$instance->files_manager,'generate_css'])) WP_CLI::error('HMP_ELEMENTOR_UNAVAILABLE');
   $css=$expected_root.'/wp-content/uploads/elementor/css';
   if (rtrim(Elementor\\Core\\Files\\Base::get_base_uploads_dir(),'/').'/css'!==$css
    || realpath($css)!==$css || !is_dir($css) || !is_writable($css)
    || trim(Elementor\\Core\\Files\\Base::DEFAULT_FILES_DIR,'/')!=='css') WP_CLI::error('HMP_ELEMENTOR_DIRECTORY_UNVERIFIED');
   // Never dispatch the broad clear-cache event; it may cascade into Rocket, CDN or preload.
   // The callbacks on the unused clear event remain installed and are never invoked here.
   if ($generate_blocked) WP_CLI::error('HMP_ELEMENTOR_CALLBACKS_UNVERIFIED');
   $do_not_dispatch=['elementor/core/files/clear_cache','before_rocket_clean_domain','after_rocket_clean_domain'];
   $event_baseline=array_map('did_action',$do_not_dispatch);
   $manifest=function() use ($css) {
    clearstatcache(true);
    $out=[];
    foreach (new DirectoryIterator($css) as $f) {
     if ($f->isDot()) continue;
     if ($f->isLink() || !$f->isFile() || $f->getSize()>2097152 || !preg_match('/^[A-Za-z0-9_-]+[.]css$/D',$f->getFilename()) || count($out)>=500
      || stat($f->getPathname())['nlink']!==1) WP_CLI::error('HMP_ELEMENTOR_UNSAFE_CSS_TREE');
     $out[$f->getFilename()]=[$f->getInode(),$f->getMTime(),$f->getSize()];
    }
    return $out;
   };
   $before=$manifest();
   if (!$before) WP_CLI::error('HMP_ELEMENTOR_NO_CSS_BASELINE');
   // PHP reports filesystem mtimes in whole seconds. Start in a strictly later
   // second than the existing CSS so rewriting identical bytes remains observable.
   $latest=max(array_column($before,1));
   $deadline=hrtime(true)+1250000000;
   if ($latest>time()) WP_CLI::error('HMP_ELEMENTOR_CSS_CLOCK_UNVERIFIED');
   while (time()<=$latest && hrtime(true)<$deadline) usleep(25000);
   if (time()<=$latest || $manifest()!==$before) WP_CLI::error('HMP_ELEMENTOR_CSS_BASELINE_BUSY');
   $docs=new WP_Query([
    'post_type'=>get_post_types(),'posts_per_page'=>501,'fields'=>'ids','no_found_rows'=>true,
    'meta_query'=>[['key'=>Elementor\\Core\\Base\\Document::BUILT_WITH_ELEMENTOR_META_KEY,'compare'=>'EXISTS']],
   ]);
   if (count($docs->posts)>500) WP_CLI::error('HMP_ELEMENTOR_CSS_SCOPE_TOO_LARGE');
   $expected=[];
   foreach ($docs->posts as $id) {
    $name='post-'.(int)$id.'.css';
    if (!isset($before[$name]) || !Elementor\\Plugin::$instance->documents->get_doc_for_frontend($id)) continue;
    if (!is_writable($css.'/'.$name)) WP_CLI::error('HMP_ELEMENTOR_CSS_NOT_WRITABLE');
    $expected[]=$name;
   }
   if (!$expected || $manifest()!==$before || time()<=$latest) WP_CLI::error('HMP_ELEMENTOR_CSS_BASELINE_BUSY');
   $write_failure=false;
   set_error_handler(static function($level,$message) use (&$write_failure){
    if ($level===E_WARNING && preg_match('/(?:file_put_contents|unlink)\\(/',$message)) $write_failure=true;
    return false;
   });
   try { Elementor\\Plugin::$instance->files_manager->generate_css(); }
   finally { restore_error_handler(); }
   if ($write_failure) WP_CLI::error('HMP_ELEMENTOR_CSS_WRITE_NOT_VERIFIED');
   if ($event_baseline!==array_map('did_action',$do_not_dispatch))
    WP_CLI::error('HMP_ELEMENTOR_UNEXPECTED_CACHE_EVENT');
   $after=$manifest();
   $rebuilt=0;
   foreach ($after as $name=>$info) if (isset($before[$name]) && $before[$name]!==$info && $info[2]>0) ++$rebuilt;
   foreach ($expected as $name) {
    if (!isset($after[$name]) || $after[$name][2]<=0 || $before[$name]===$after[$name])
     WP_CLI::error('HMP_ELEMENTOR_CSS_WRITE_NOT_VERIFIED');
   }
   if (!$rebuilt) WP_CLI::error('HMP_ELEMENTOR_REBUILD_NOT_VERIFIED');
   echo "\\n";
   ${quote}['phase'=>'elementor_css','before'=>count($before),'after'=>count($after),'rebuilt'=>$rebuilt,'global_flush'=>false]);
  `;
 }
 // Detection needs no theme; generated frontend CSS must include theme-registered widgets and controls.
 const opts=' --path='+shell(root)+' --url='+shell(home)+(phase==='probe'?' --skip-themes':'')+' --no-color --quiet';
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
  need(Object.keys(x).length===7&&typeof x.rocket==='boolean'&&['inactive','unsafe_path','directory_absent','host_absent','host_verified'].includes(x.rocket_status)&&typeof x.elementor==='boolean'&&(x.rocket===(x.rocket_status!=='inactive'))&&typeof x.rocket_clear_hook==='boolean'&&Number.isInteger(x.other_clear_hooks)&&x.other_clear_hooks>=0&&x.other_clear_hooks<=100&&typeof x.generate_blocked==='boolean'&&(!x.rocket_clear_hook||x.rocket&&x.elementor),'WP_CACHE_OUTPUT_INVALID');
  return {status:'STAGING_WP_CACHE_DETECTED',wp_rocket_page:x.rocket,wp_rocket_cache_root_verified:x.rocket_status==='host_verified',wp_rocket_page_cache_state:x.rocket_status,elementor:x.elementor,elementor_rocket_clear_hook:x.rocket_clear_hook,elementor_other_clear_hooks:x.other_clear_hooks,elementor_generate_callbacks_blocked:x.generate_blocked};
 }
 need(phase==='elementor_css'&&Object.keys(x).length===5&&x.global_flush===false&&[x.before,x.after,x.rebuilt].every(n=>Number.isInteger(n)&&n>0&&n<=500)&&x.rebuilt<=Math.min(x.before,x.after),'WP_CACHE_OUTPUT_INVALID');
 return {status:'ELEMENTOR_CSS_REBUILD_VERIFIED',before:x.before,after:x.after,rebuilt:x.rebuilt,global_flush:false};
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
     const known=['HMP_TARGET_UNVERIFIED','HMP_TARGET_DATABASE_UNVERIFIED','HMP_ELEMENTOR_UNAVAILABLE','HMP_ELEMENTOR_DIRECTORY_UNVERIFIED','HMP_ELEMENTOR_CALLBACKS_UNVERIFIED','HMP_ELEMENTOR_UNEXPECTED_CACHE_EVENT','HMP_ELEMENTOR_UNSAFE_CSS_TREE','HMP_ELEMENTOR_NO_CSS_BASELINE','HMP_ELEMENTOR_CSS_SCOPE_TOO_LARGE','HMP_ELEMENTOR_CSS_NOT_WRITABLE','HMP_ELEMENTOR_CSS_WRITE_NOT_VERIFIED','HMP_ELEMENTOR_CSS_CLOCK_UNVERIFIED','HMP_ELEMENTOR_CSS_BASELINE_BUSY','HMP_ELEMENTOR_REBUILD_NOT_VERIFIED','HMP_ROCKET_UNAVAILABLE','HMP_ROCKET_CACHE_ROOT_UNVERIFIED','HMP_ROCKET_CACHE_NOT_WARM','HMP_ROCKET_ALIAS_CONFIGURATION_UNVERIFIED','HMP_ROCKET_CACHE_HOST_UNVERIFIED','HMP_ROCKET_UNSAFE_CACHE_TREE','HMP_ROCKET_EVENT_ISOLATION_UNVERIFIED','HMP_ROCKET_PURGE_NOT_VERIFIED'];
     const safe=known.find(x=>new RegExp('(?:^|\\s)'+x+'(?:\\s|$)').test(diagnostic));
     reject(new GateError(safe??'WP_CACHE_COMMAND_NOT_VERIFIED'));return;
    }
    resolve(out);
   });
  });
 });
}
