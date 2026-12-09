<?php
// The upload pages share the form and the storing; each checks the file
// its own way.
function form($title) {
    echo "<html><body><h1>$title</h1><form method=\"post\" enctype=\"multipart/form-data\">" .
        "<input type=\"text\" name=\"caption\"><input type=\"file\" name=\"file\"><button>Upload</button></form>";
}
function store($name) {
    $dest = __DIR__ . '/uploads/' . $name;
    if (!move_uploaded_file($_FILES['file']['tmp_name'], $dest)) {
        http_response_code(500);
        exit('<p>Could not store the file.</p>');
    }
    $url = '/uploads/' . rawurlencode($name);
    echo '<p>Uploaded: <a href="' . htmlspecialchars($url) . '">' . htmlspecialchars($name) . '</a></p>';
}
function reject($why) {
    http_response_code(400);
    exit('<p>Rejected: ' . htmlspecialchars($why) . '</p>');
}
function ext($name) { return strtolower(pathinfo($name, PATHINFO_EXTENSION)); }
