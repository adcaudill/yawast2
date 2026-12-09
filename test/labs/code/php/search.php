<?php
// SQL injection, not code injection: a quote breaks the query.
$db = new PDO('sqlite::memory:');
$db->exec("CREATE TABLE items (name TEXT); INSERT INTO items VALUES ('widget'), ('gadget');");
try {
    $rows = $db->query("SELECT name FROM items WHERE name LIKE '%" . ($_GET['q'] ?? '') . "%'", PDO::FETCH_COLUMN, 0);
    echo '<p>' . htmlspecialchars(implode(', ', $rows->fetchAll())) . '</p>';
} catch (Throwable $e) {
    http_response_code(500);
    echo '<p>Search failed.</p>';
}
