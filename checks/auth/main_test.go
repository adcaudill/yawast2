package auth_test

import (
	"os"
	"testing"

	"github.com/adcaudill/yawast2/internal/totp"
)

// TestMain runs the TOTP clock three times faster, for the scanner and the
// tests' servers alike: a 30-second step passes in ten. Faster would leave
// too little of a step for two sign-ins in one (the code reuse test).
func TestMain(m *testing.M) {
	restore := totp.SpeedUp(3)
	code := m.Run()
	restore()
	os.Exit(code)
}
