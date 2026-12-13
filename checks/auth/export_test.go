package auth

// SetMaxWrongCodes sets how many wrong codes the lockout test enters, for
// the rest of the test.
func SetMaxWrongCodes(t interface{ Cleanup(func()) }, n int) {
	old := maxWrongCodes
	maxWrongCodes = n
	t.Cleanup(func() { maxWrongCodes = old })
}
