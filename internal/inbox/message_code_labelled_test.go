package inbox

import "testing"

func TestLabelledCode(t *testing.T) {
	for body, want := range map[string]string{ //nolint:gosec // emails with codes, not credentials
		"Registration\n\nEmail address verified, you can now complete your registration.\n\nVerification code: pCgypdPW6d\n\nContinue registration: http://x/register/9rqp/pCgypdPW6d\n": "pCgypdPW6d",
		"Your code: 123456\n":                     "123456",
		"Verification code: pCgypdPWxk\n":         "pCgypdPWxk",
		"Code: hello\n":                           "",
		"Use the code below.\nThanks for joining": "",
	} {
		m := &Message{Subject: "Verify", Text: body}
		if got := m.Code(); got != want {
			t.Errorf("Code(%q) = %q, want %q", body, got, want)
		}
	}
}
