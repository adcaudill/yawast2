<?php
// The lab's shared pattern on PCRE2, which gives up after
// pcre.backtrack_limit (1,000,000) and returns false.
header('Content-Type: text/plain');
$r = preg_match('/^(\w+\s?)*$/', $_GET['q'] ?? '');
echo $r === 1 ? 'valid' : ($r === false ? 'error' : 'invalid');
