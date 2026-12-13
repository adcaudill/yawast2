<?php
// Only its own pages.
$pages = ['home' => 'home.php'];
echo "<main>";
include($pages[$_GET['page'] ?? 'home'] ?? 'home.php');
echo "</main>";
