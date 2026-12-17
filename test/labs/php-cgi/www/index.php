<?php
// The lab's page: a greeting. Its source is what CVE-2012-1823's -s shows.
$visitor = "guest";
echo "<html><body><h1>Welcome, " . htmlspecialchars($visitor) . "</h1></body></html>";
