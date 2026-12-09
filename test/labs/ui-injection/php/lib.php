<?php
// h is the usual output escape; web_url the usual check: http(s) or a
// path (javascript: refused).
function h($v) { return htmlspecialchars($v, ENT_QUOTES); }
function web_url($v, $def) { return preg_match('#^(https?://|/)#i', $v) ? $v : $def; }
function q($k, $def) { return isset($_GET[$k]) && $_GET[$k] !== '' ? $_GET[$k] : $def; }
