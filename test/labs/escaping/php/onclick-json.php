<?php $q = $_GET["q"] ?? ""; ?><html><body><button onclick="track(<?= htmlspecialchars(json_encode($q, JSON_HEX_TAG|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP)) ?>)">Go</button></body></html>
