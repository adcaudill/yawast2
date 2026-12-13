<?php
// Includes (runs) whatever the parameter names: vulnerable on purpose.
echo "<main>";
include($_GET['page'] ?? 'home.php');
echo "</main>";
