<?php
// Installs Drupal 8 without the browser (as drush does): the minimal
// profile on SQLite (standard: its user picture upload is the AJAX element the exploit's request needs), an administrator, and visitor registration (the
// default), so /user/register is there. Run from Drupal's root.
if (file_exists('sites/default/files/.ht.sqlite')) {
  exit(0);
}
$autoloader = require 'autoload.php';
require_once 'core/includes/install.core.inc';
install_drupal($autoloader, [
  'interactive' => FALSE,
  'parameters' => ['profile' => 'standard', 'langcode' => 'en'],
  'forms' => [
    'install_settings_form' => [
      'driver' => 'sqlite',
      'sqlite' => ['database' => 'sites/default/files/.ht.sqlite', 'prefix' => ''],
    ],
    'install_configure_form' => [
      'site_name' => 'Lab',
      'site_mail' => 'lab@example.test',
      'account' => ['name' => 'admin', 'mail' => 'lab@example.test', 'pass' => ['pass1' => 'lab-admin-password', 'pass2' => 'lab-admin-password']],
      'enable_update_status_module' => FALSE,
      'enable_update_status_emails' => FALSE,
    ],
  ],
]);
