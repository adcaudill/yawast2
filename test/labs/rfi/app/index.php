<!DOCTYPE html>
<html><head><title>RFI lab</title></head><body>
<h1>RFI lab</h1>
<ul>
  <li><a href="page.php?page=home.php">include($page)</a></li>
  <li><a href="suffix.php?page=home">include($page . '.php')</a></li>
  <li><a href="read.php?page=home.php">file_get_contents($page), shown escaped</a></li>
  <li><a href="safe.php?page=home">an allow-list</a></li>
</ul>
</body></html>
