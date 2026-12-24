package auth

import (
	"testing"

	"github.com/adcaudill/yawast2/internal/inbox"
)

// The password a message carries: never a word or a link after "password".
func TestPasswordIn(t *testing.T) {
	for _, tt := range []struct {
		name, text, typed, want string
		own                     bool
	}{
		{"one the site made", "Your temporary password is: Xk29-mmQz1", "", "Xk29-mmQz1", false},
		{"the one typed", "You can sign in with Typed-pass-1.", "Typed-pass-1", "Typed-pass-1", true},
		{"a link to set one", "To set your password ( http://shop.example/set?t=8f2a91 ) follow it.", "", "", false},
		{"a link after a colon", "Set your password: https://shop.example/set?t=8f2a91", "", "", false},
		{"a word", "Your password is: below", "", "", false},
		{"none", "Welcome to the shop.", "Typed-pass-1", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, own := passwordIn(&inbox.Message{Text: tt.text}, tt.typed)
			if got != tt.want || own != tt.own {
				t.Errorf("%q, %v (want %q, %v)", got, own, tt.want, tt.own)
			}
		})
	}
}
