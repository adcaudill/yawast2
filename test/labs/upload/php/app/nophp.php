<?php require 'lib.php'; form('Upload (no PHP of any kind)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = basename($_FILES['file']['name']);
    // Anything PHP could run, in any case: what's left is SSI's .shtml.
    if (stripos($name, '.ph') !== false) { reject('PHP files are not allowed'); }
    store($name);
}
