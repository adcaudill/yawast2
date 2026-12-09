<?php require 'lib.php'; form('Upload an image (type checked)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // The type the browser sent: the client chooses it.
    if (strpos($_FILES['file']['type'], 'image/') !== 0) { reject('images only'); }
    store(basename($_FILES['file']['name']));
}
