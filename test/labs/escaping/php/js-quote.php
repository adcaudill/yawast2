<?php $q = $_GET["q"] ?? "";
// Quotes and angle brackets escaped for the string; backslashes forgotten.
$s = str_replace(["'", '"', "<", ">"], ["\\'", '\\"', "\\x3c", "\\x3e"], $q); ?>
<html><body><script>var q = '<?= $s ?>';</script></body></html>
