<?php require 'lib.php'; form('Upload (no PHP)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = basename($_FILES['file']['name']);
    if (ext($name) === 'php') { reject('PHP files are not allowed'); }
    store($name);
}
