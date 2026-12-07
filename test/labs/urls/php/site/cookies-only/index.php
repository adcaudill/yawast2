<?php
// PHP's defaults: cookies only.
session_start();
$_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
?>
<html><body><h1>Catalog</h1><ul>
<li><a href="item.php?id=1">Blue Widget</a></li>
<li><a href="item.php?id=2">Red Widget</a></li>
</ul></body></html>
