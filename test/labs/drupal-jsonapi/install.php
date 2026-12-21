<?php
// Installs Drupal 11 without the browser (as drush does): the standard
// profile on PostgreSQL ($DB names the database), an administrator, then
// the JSON:API module (read-only, as it ships: anonymous users read
// published content) and one published article. Run from Drupal's root.
$db = getenv('DB');
if (file_exists('sites/default/files/.lab-installed')) {
  exit(0);
}
$autoloader = require 'autoload.php';
require_once 'core/includes/install.core.inc';
install_drupal($autoloader, [
  'interactive' => FALSE,
  'parameters' => ['profile' => 'standard', 'langcode' => 'en'],
  'forms' => [
    'install_settings_form' => [
      'driver' => 'Drupal\\pgsql\\Driver\\Database\\pgsql',
      'Drupal\\pgsql\\Driver\\Database\\pgsql' => [
        'host' => 'db', 'port' => '5432', 'database' => $db,
        'username' => 'drupal', 'password' => 'drupal-lab-only', 'prefix' => '',
      ],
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
$kernel = \Drupal\Core\DrupalKernel::createFromRequest(\Symfony\Component\HttpFoundation\Request::createFromGlobals(), $autoloader, 'prod');
$kernel->boot();
$kernel->preHandle(\Symfony\Component\HttpFoundation\Request::createFromGlobals());
\Drupal::service('module_installer')->install(['jsonapi']);
// Drupal 11.4's standard profile no longer makes the article type.
if (!\Drupal\node\Entity\NodeType::load('article')) {
  \Drupal\node\Entity\NodeType::create(['type' => 'article', 'name' => 'Article'])->save();
  user_role_grant_permissions('anonymous', ['access content']);
}
\Drupal\node\Entity\Node::create(['type' => 'article', 'title' => 'Lab article', 'status' => 1])->save();
drupal_flush_all_caches();
touch('sites/default/files/.lab-installed');
