<?php require 'lib.php'; form('Upload (no checks)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') { store(basename($_FILES['file']['name'])); }
