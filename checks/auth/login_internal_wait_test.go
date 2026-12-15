package auth

import (
	"testing"
	"time"
)

func TestSiteWait(t *testing.T) {
	cases := map[string]time.Duration{
		"GraphQL error: Too many requests, please try again in 44 seconds.": 44 * time.Second,
		"Too many login attempts. Please try again in 2 minutes.":           2 * time.Minute,
		"You have been rate limited; try again after 30s":                   30 * time.Second,
		"Wrong password. Try again.":                                        0,
		"Please try again in a moment.":                                     0,
	}
	for text, want := range cases {
		if got := siteWait(text); got != want {
			t.Errorf("siteWait(%q) = %v, want %v", text, got, want)
		}
	}
	if m := askedWait.FindStringSubmatch("x did not succeed (the site asks to wait 44s: too many sign-ins)"); m == nil || m[1] != "44s" {
		t.Errorf("askedWait: %v", m)
	}
}
