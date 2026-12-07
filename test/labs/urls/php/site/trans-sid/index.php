<?php
// session.use_trans_sid on, session.use_only_cookies off (trans-sid.conf).
session_start();
$_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
?>
<html><body><h1>Catalog</h1><ul>
<li><a href="item.php?id=1">Blue Widget</a></li>
<li><a href="item.php?id=2">Red Widget</a></li>
</ul></body></html>
