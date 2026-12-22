package auth

import "testing"

// TestNoticeWords: emails that tell a password was changed are notices; a
// reset link's email isn't.
func TestNoticeWords(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{
		"Password for ywmiy00dq5 changed on Nextcloud": true,
		"Your password has been changed":               true,
		"Password changed":                             true,
		"Nextcloud password reset":                     false,
		"Your OpenProject password To change your password, click on the following link": false,
		"Reset your password": false,
	} {
		if got := noticeWords.MatchString(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}
