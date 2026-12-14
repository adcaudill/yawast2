<?php
// Remembers a theme and a language, each from the query string.
$page = basename(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH));
if ($page === 'raw.php' && isset($_GET['theme'])) {
    // Hand-built header: the value as given (vulnerable on purpose).
    header('Set-Cookie: theme=' . $_GET['theme'] . '; Path=/; HttpOnly; SameSite=Lax');
} elseif ($page === 'setcookie.php' && isset($_GET['lang'])) {
    // setcookie() percent-encodes the value.
    setcookie('lang', $_GET['lang'], ['path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
} elseif ($page === 'allowlist.php' && in_array($_GET['lang'] ?? '', ['en', 'de', 'fr'], true)) {
    setcookie('lang', $_GET['lang'], ['path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
}
echo '<html><head><title>Preferences</title></head><body><h1>Preferences</h1><ul>'
   . '<li><a href="/raw.php?theme=dark">Dark theme</a></li>'
   . '<li><a href="/setcookie.php?lang=en">English</a></li>'
   . '<li><a href="/allowlist.php?lang=de">Deutsch</a></li></ul></body></html>';
