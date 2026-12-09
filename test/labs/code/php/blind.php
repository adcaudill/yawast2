<?php
ini_set('display_errors', '0');
try {
    eval('$event = \'' . ($_GET['name'] ?? '') . '\';');
    echo '<p>Thanks.</p>';
} catch (Throwable $e) {
    http_response_code(500);
    echo '<p>Something went wrong.</p>';
}
