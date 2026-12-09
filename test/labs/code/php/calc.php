<?php echo '<p>Result: ' . eval('return ' . ($_GET['expr'] ?? '0') . ';') . '</p>';
