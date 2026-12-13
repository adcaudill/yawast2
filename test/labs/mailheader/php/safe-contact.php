<?php
// The same form, safe: the address must be one address, line breaks are
// taken out of the name and subject, and the visitor goes in Reply-To.
session_start();
if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }
$sent = false;
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
    $clean = fn($s) => str_replace(["\r", "\n"], ' ', $s);
    $email = $_POST['email'] ?? '';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $email)) {
        $error = 'Please give a valid email address.';
    } else {
        $name = $clean($_POST['name'] ?? '');
        $subject = $clean($_POST['subject'] ?? 'Contact form');
        $sent = mail('owner@lab.test', $subject, $_POST['message'] ?? '', "From: site@lab.test\r\nReply-To: $name <$email>");
    }
}
?>
<!DOCTYPE html>
<html><head><title>Contact us</title></head><body>
<h1>Contact us (validated)</h1>
<?php if ($sent): ?><p>Thanks, we'll be in touch.</p><?php endif; ?>
<?php if ($error): ?><p><?= htmlspecialchars($error) ?></p><?php endif; ?>
<form method="post" action="safe-contact.php">
  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
  <label>Your name <input name="name"></label>
  <label>Email <input type="email" name="email" required></label>
  <label>Subject <input name="subject"></label>
  <label>Message <textarea name="message"></textarea></label>
  <button>Send</button>
</form>
</body></html>
