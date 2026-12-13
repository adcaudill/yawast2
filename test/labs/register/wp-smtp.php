<?php
// The lab's WordPress sends its mail to Mailpit.
add_action('phpmailer_init', function ($m) {
	$m->isSMTP();
	$m->Host = 'mail';
	$m->Port = 1025;
	$m->SMTPAuth = false;
	$m->SMTPAutoTLS = false;
});
add_filter('wp_mail_from', function () { return 'wordpress@lab.test'; });
