package version

import (
	"strings"
	"testing"
)

func TestUserAgent(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v0.16.0"
	if got := ServiceUserAgent(); got != "yawast/0.16.0 (like YAWAST/0.11.0/PY)" {
		t.Errorf("service: %q", got)
	}
	want := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"yawast/0.16.0 (like YAWAST/0.11.0/PY) Chrome/" + chromeVersion + ".0.0.0 Safari/537.36"
	if got := UserAgent(); got != want {
		t.Errorf("got %q", got)
	}
	Version = "dev"
	if !strings.Contains(UserAgent(), " yawast/dev (like YAWAST/0.11.0/PY) ") {
		t.Errorf("dev: %q", UserAgent())
	}
}
