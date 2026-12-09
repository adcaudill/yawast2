<?php require 'lib.php'; form('Upload an image (checked)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = basename($_FILES['file']['name']);
    // The last extension, and the file's header: both pass for a.php.gif
    // that starts GIF89a.
    if (!in_array(ext($name), ['gif', 'png', 'jpg', 'jpeg'], true)) { reject('images only'); }
    if (@getimagesize($_FILES['file']['tmp_name']) === false) { reject('not an image'); }
    store($name);
}
