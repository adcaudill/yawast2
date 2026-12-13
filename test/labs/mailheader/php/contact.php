<?php
// A contact form as many are written: the visitor's name and address go
// straight into the From header, and the subject into the Subject, with
// PHP's mail(). A line break in any of them starts a header of the
// visitor's own. Vulnerable on purpose: lab use only.
session_start();
if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }
$sent = false;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
    $name = $_POST['name'] ?? '';
    $email = $_POST['email'] ?? '';
    $subject = $_POST['subject'] ?? 'Contact form';
    $message = $_POST['message'] ?? '';
    $sent = mail('owner@lab.test', $subject, $message, "From: $name <$email>");
}
?>
<!DOCTYPE html>
<html><head><title>Contact us</title></head><body>
<h1>Contact us</h1>
<?php if ($sent): ?><p>Thanks, we'll be in touch.</p><?php endif; ?>
<form method="post" action="contact.php">
  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
  <label>Your name <input name="name"></label>
  <label>Email <input type="email" name="email" required></label>
  <label>Subject <input name="subject"></label>
  <label>Message <textarea name="message"></textarea></label>
  <button>Send</button>
</form>
</body></html>
