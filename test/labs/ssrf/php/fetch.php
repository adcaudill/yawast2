<?php
// Shows what file_get_contents returns for the URL (http://, file://): vulnerable on purpose.
$body = @file_get_contents($_GET['url'] ?? '');
echo '<html><head><title>Fetch</title></head><body><pre>' . htmlspecialchars((string)$body) . '</pre></body></html>';
