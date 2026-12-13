<?php
// Fetches with cURL and shows only the outcome, or its error: vulnerable on purpose.
$ch = curl_init($_GET['url'] ?? '');
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 3]);
$ok = curl_exec($ch);
$msg = $ok === false ? 'cURL error ' . curl_errno($ch) . ': ' . curl_error($ch) : 'HTTP ' . curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
echo '<html><head><title>Check a URL</title></head><body><p>' . htmlspecialchars($msg) . '</p></body></html>';
