<?php
// Includes the name with .php added: still a URL, and still run.
echo "<main>";
include(($_GET['page'] ?? 'home') . '.php');
echo "</main>";
