<?php require 'lib.php'; form('Upload an image (safe)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $info = @getimagesize($_FILES['file']['tmp_name']);
    $types = [IMAGETYPE_GIF => 'gif', IMAGETYPE_PNG => 'png', IMAGETYPE_JPEG => 'jpg'];
    if ($info === false || !isset($types[$info[2]]) || !in_array(ext($_FILES['file']['name']), ['gif', 'png', 'jpg', 'jpeg'], true)) {
        reject('images only');
    }
    // A name of its own, with the extension of the type it found.
    store(bin2hex(random_bytes(8)) . '.' . $types[$info[2]]);
}
