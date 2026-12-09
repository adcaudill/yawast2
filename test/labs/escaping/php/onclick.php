<?php $q = $_GET["q"] ?? ""; ?><html><body><button onclick="track('<?= htmlspecialchars($q, ENT_QUOTES) ?>')">Go</button></body></html>
