<?php $q = $_GET["q"] ?? ""; ?><html><body><p>Results for <?= htmlspecialchars($q) ?></p><input name="n" value="<?= htmlspecialchars($q) ?>"></body></html>
