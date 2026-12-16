package auth

// SetMaxWrongCodes sets how many wrong codes the lockout test enters, for
// the rest of the test.
func SetMaxWrongCodes(t interface{ Cleanup(func()) }, n int) {
	old := maxWrongCodes
	maxWrongCodes = n
	t.Cleanup(func() { maxWrongCodes = old })
}

// SetLockoutAttempts sets how many wrong passwords the lockout check
// enters, for the rest of the test.
func SetLockoutAttempts(t interface{ Cleanup(func()) }, n int) {
	old := lockoutAttempts
	lockoutAttempts = n
	t.Cleanup(func() { lockoutAttempts = old })
}

// SetMaxWrongEmailCodes sets how many wrong emailed codes auth.email-code
// enters, for a test.
func SetMaxWrongEmailCodes(t interface{ Cleanup(func()) }, n int) {
	old := maxWrongEmailCodes
	maxWrongEmailCodes = n
	t.Cleanup(func() { maxWrongEmailCodes = old })
}
