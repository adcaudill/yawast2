package auth

import "time"

// SetIdleMargin sets how much longer than --idle-timeout the idle session
// is left, for TestMain, since tests run together.
func SetIdleMargin(d time.Duration) { idleMargin = d }

// SetWrongCodes sets how many wrong codes the lockout tests enter, an
// authenticator's and emailed ones: for TestMain, since tests run together.
func SetWrongCodes(totp, email int) {
	maxWrongCodes, maxWrongEmailCodes = totp, email
}

// SetLockoutAttempts sets how many wrong passwords the lockout check
// enters, for the rest of the test.
func SetLockoutAttempts(t interface{ Cleanup(func()) }, n int) {
	old := lockoutAttempts
	lockoutAttempts = n
	t.Cleanup(func() { lockoutAttempts = old })
}
