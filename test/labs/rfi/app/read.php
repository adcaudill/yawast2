<?php
// Reads the file and shows it, escaped: file reading, not inclusion.
echo "<pre>" . htmlspecialchars((string)@file_get_contents($_GET['page'] ?? 'home.php')) . "</pre>";
