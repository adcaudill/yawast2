<?php
// Installs Drupal 8 without the browser (as drush does): the standard
// profile on SQLite and an administrator; then, as a site serving its
// content over REST would, the HAL, Serialization and RESTful Web Services
// modules, nodes over REST in hal_json (GET, POST and PATCH; anonymous
// users may read content, not create it), and one
// published article. Run from Drupal's root.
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

// A fresh process for the site as installed.
$kernel = \Drupal\Core\DrupalKernel::createFromRequest(\Symfony\Component\HttpFoundation\Request::createFromGlobals(), $autoloader, 'prod');
$kernel->boot();
$kernel->preHandle(\Symfony\Component\HttpFoundation\Request::createFromGlobals());
\Drupal::service('module_installer')->install(['hal', 'serialization', 'rest']);
\Drupal\rest\Entity\RestResourceConfig::create([
  'id' => 'entity.node',
  'plugin_id' => 'entity:node',
  'granularity' => 'resource',
  'configuration' => ['methods' => ['GET', 'POST', 'PATCH'], 'formats' => ['hal_json'], 'authentication' => ['cookie']],
])->save();
\Drupal\node\Entity\Node::create(['type' => 'article', 'title' => 'Lab article', 'status' => 1])->save();
drupal_flush_all_caches();
