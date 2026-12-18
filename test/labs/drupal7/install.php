<?php
// Installs Drupal 7 without the browser (as drush site-install does): the
// minimal profile on MySQL, and an administrator. Run from Drupal's root.
// Arguments: the database name.
define('DRUPAL_ROOT', getcwd());
define('MAINTENANCE_MODE', 'install');
$_SERVER['HTTP_HOST'] = 'localhost';
$_SERVER['SCRIPT_NAME'] = '/install.php';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['REQUEST_METHOD'] = 'GET';
require_once DRUPAL_ROOT . '/includes/install.core.inc';
$db = $argv[1];
install_drupal(array(
  'interactive' => FALSE,
  'parameters' => array('profile' => 'minimal', 'locale' => 'en'),
  'forms' => array(
    'install_settings_form' => array(
      'driver' => 'mysql',
      'mysql' => array('database' => $db, 'username' => 'root', 'password' => 'lab-only-db-password',
                       'host' => 'mysql', 'port' => '', 'prefix' => ''),
    ),
    'install_configure_form' => array(
      'site_name' => 'Lab',
      'site_mail' => 'lab@example.test',
      'account' => array('name' => 'admin', 'mail' => 'lab@example.test',
                         'pass' => array('pass1' => 'lab-admin-password', 'pass2' => 'lab-admin-password')),
      'site_default_country' => '',
      'date_default_timezone' => 'UTC',
      'update_status_module' => array(),
      'clean_url' => FALSE,
    ),
  ),
));
